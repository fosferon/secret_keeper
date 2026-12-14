defmodule SecretKeeperHardeningTest do
  use SecretKeeper.DataCase, async: false

  import ExUnit.CaptureLog
  alias SecretKeeper.{AuditEvent, Secret, TestKeys, TestRepo, Value}

  defmodule RaceStore do
    @moduledoc false
    @behaviour SecretKeeper.Store
    alias SecretKeeper.Store.Ecto, as: S
    defdelegate get(id, o), to: S
    defdelegate get_by_owner_name(a, b, c, o), to: S
    defdelegate insert(c, o), to: S
    defdelegate update(c, o), to: S
    defdelegate delete(s, o), to: S
    defdelegate touch(s, o), to: S
    defdelegate list_by_key_id(k, o), to: S
    defdelegate list_by_owner_type(t, o), to: S
    defdelegate transaction(f, o), to: S

    # simulates a concurrent delete landing right after the load
    def get_for_update(id, opts) do
      {:ok, secret} = S.get_for_update(id, opts)
      opts[:repo].delete!(secret)
      {:ok, secret}
    end
  end

  defmodule BadTouchStore do
    @moduledoc false
    @behaviour SecretKeeper.Store
    alias SecretKeeper.Store.Ecto, as: S
    defdelegate get(id, o), to: S
    defdelegate get_by_owner_name(a, b, c, o), to: S
    defdelegate insert(c, o), to: S
    defdelegate update(c, o), to: S
    defdelegate delete(s, o), to: S
    defdelegate list_by_key_id(k, o), to: S
    defdelegate list_by_owner_type(t, o), to: S
    defdelegate transaction(f, o), to: S
    defdelegate get_for_update(id, o), to: S
    def touch(_s, opts), do: opts[:repo].query!("SELECT * FROM no_such_table_xyz")
  end

  defmodule WeirdErrStore do
    @moduledoc false
    @behaviour SecretKeeper.Store
    alias SecretKeeper.Store.Ecto, as: S
    defdelegate get_by_owner_name(a, b, c, o), to: S
    defdelegate update(c, o), to: S
    defdelegate delete(s, o), to: S
    defdelegate touch(s, o), to: S
    defdelegate list_by_key_id(k, o), to: S
    defdelegate list_by_owner_type(t, o), to: S
    defdelegate transaction(f, o), to: S
    defdelegate get_for_update(id, o), to: S
    defdelegate get(id, o), to: S
    def insert(_c, _o), do: {:error, :boom}
  end

  setup do
    {:ok, opts: [repo: TestRepo, key_provider: TestKeys.config()]}
  end

  defp audits, do: TestRepo.all(AuditEvent) |> Enum.sort_by(& &1.id)

  test "NUL / invalid UTF-8 input returns :invalid, also in a committing transaction", %{opts: o} do
    assert {:ok, {:error, :invalid}} =
             TestRepo.transaction(fn ->
               SecretKeeper.put({"site", "a\0b"}, "n", "t", "x", o)
             end)

    assert {:error, :invalid} = SecretKeeper.put({"site", <<0xFF>>}, "n", "t", "x", o)

    assert {:error, :invalid} =
             SecretKeeper.put({"site", 1}, "n", "t", "x", [metadata: %{"k" => "x\0y"}] ++ o)

    assert {:error, :invalid} =
             SecretKeeper.put({"site", 1}, "n", "t", "x", [metadata: %{"k\0" => 1}] ++ o)

    assert {:error, :invalid} =
             SecretKeeper.put(
               {"site", 1},
               "n",
               "t",
               "x",
               [metadata: %{"a" => [%{"b" => <<0xFF>>}]}] ++ o
             )

    assert {:ok, :done} =
             TestRepo.transaction(fn ->
               {:error, :invalid} = SecretKeeper.put({"site", "z\0"}, "n", "t", "x", o)
               :done
             end)
  end

  test "metadata that Jason cannot encode is :invalid, never a raise", %{opts: o} do
    assert {:error, :invalid} =
             SecretKeeper.put({"site", 1}, "n", "t", "x", [metadata: %{{"k"} => 1}] ++ o)

    assert {:error, :invalid} =
             SecretKeeper.put({"site", 1}, "n", "t", "x", [metadata: %{"k" => {1}}] ++ o)
  end

  test "non-list opts are :invalid on every public function", %{opts: o} do
    {:ok, id} = SecretKeeper.put({"site", 1}, "a", "password", "x", o)

    for bad <- [:system, %{repo: TestRepo}, "opts", nil] do
      assert {:error, :invalid} = SecretKeeper.put({"site", 1}, "b", "password", "x", bad)
      assert {:error, :invalid} = SecretKeeper.update(id, "y", bad)
      assert {:error, :invalid} = SecretKeeper.fetch(id, bad)
      assert {:error, :invalid} = SecretKeeper.describe(id, bad)
      assert {:error, :invalid} = SecretKeeper.delete(id, bad)
      assert {:error, :invalid} = SecretKeeper.orphans("site", [], bad)
      assert {:error, :invalid} = SecretKeeper.rewrap("k1", "k2", bad)
      assert {:error, :invalid} = SecretKeeper.key_status(bad)
      assert {:error, :invalid} = SecretKeeper.lookup({"site", 1}, "a", bad)
    end

    assert {:ok, v} = SecretKeeper.fetch(id, o)
    assert Value.reveal(v) == "x"
  end

  test "lookup finds a secret id by owner and name, policed as :describe", %{opts: o} do
    {:ok, id} = SecretKeeper.put({"site", 7}, "smtp", "password", "x", o)
    ref = make_ref()
    parent = self()

    :telemetry.attach(
      "l-#{inspect(ref)}",
      [:secret_keeper, :lookup, :stop],
      fn _, _, m, _ -> send(parent, {ref, m}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach("l-#{inspect(ref)}") end)

    assert {:ok, ^id} = SecretKeeper.lookup({"site", 7}, "smtp", o)
    assert_receive {^ref, %{result: :ok, secret_id: ^id, owner_type: "site", action: :lookup}}
    assert {:ok, ^id} = SecretKeeper.lookup({"site", "7"}, "smtp", o)
    assert {:error, :not_found} = SecretKeeper.lookup({"site", 8}, "smtp", o)
    assert {:error, :not_found} = SecretKeeper.lookup({"site", 7}, "imap", o)
    assert_receive {^ref, %{result: :not_found}}

    for {owner, name} <- [
          {{"site", 7}, :smtp},
          {:site, "smtp"},
          {{"site", %{}}, "smtp"},
          {{"site", 7}, "a\0b"},
          {{"site", <<0xFF>>}, "smtp"},
          {{"si\0te", 7}, "smtp"}
        ] do
      assert {:error, :invalid} = SecretKeeper.lookup(owner, name, o)
    end

    assert is_binary(id)
  end

  test "a denied lookup is :unauthorized whether or not the secret exists", %{opts: o} do
    {:ok, _} = SecretKeeper.put({"site", 7}, "smtp", "password", "x", o)
    before = length(audits())
    bob = [actor: :bob] ++ o
    assert {:error, :unauthorized} = SecretKeeper.lookup({"site", 7}, "smtp", bob)
    assert {:error, :unauthorized} = SecretKeeper.lookup({"site", 7}, "nope", bob)
    assert {:error, :unauthorized} = SecretKeeper.lookup({"site", 99}, "smtp", bob)

    rows = Enum.drop(audits(), before)
    assert length(rows) == 3

    for r <- rows do
      assert %{action: "denied", reason: "lookup", secret_id: nil, owner_type: "site"} = r
    end
  end

  test "the missing key provider warning fires only where a key is needed" do
    o = [repo: TestRepo]
    keyed = [repo: TestRepo, key_provider: TestKeys.config()]
    {:ok, id} = SecretKeeper.put({"site", 1}, "a", "password", "x", keyed)
    warn = "no :key_provider configured"

    for f <- [
          fn -> SecretKeeper.lookup({"site", 1}, "a", o) end,
          fn -> SecretKeeper.orphans("site", [], o) end,
          fn -> SecretKeeper.delete(Ecto.UUID.generate(), o) end
        ],
        do: refute(capture_log(f) =~ warn)

    for f <- [
          fn -> SecretKeeper.put({"site", 1}, "b", "password", "x", o) end,
          fn -> SecretKeeper.update(id, "y", o) end,
          fn -> SecretKeeper.fetch(id, o) end,
          fn -> SecretKeeper.describe(id, o) end,
          fn -> SecretKeeper.rewrap("k1", "k2", o) end,
          fn -> SecretKeeper.key_status(o) end
        ],
        do: assert(capture_log(f) =~ warn)
  end

  test "orphans validates and returns tagged tuples", %{opts: o} do
    {:ok, _} = SecretKeeper.put({"site", 2}, "a", "password", "x", o)
    assert {:ok, [%{owner_id: "2"}]} = SecretKeeper.orphans("site", [1], o)
    assert {:ok, []} = SecretKeeper.orphans("site", [2], o)
    assert {:error, :invalid} = SecretKeeper.orphans("site", [%URI{}], o)
    assert {:error, :invalid} = SecretKeeper.orphans("site", :nope, o)
    assert {:error, :invalid} = SecretKeeper.orphans("", [1], o)
    assert {:error, :invalid} = SecretKeeper.orphans(:site, [1], o)
    assert {:error, :invalid} = SecretKeeper.orphans("site", [1], [])
  end

  test "update racing a delete returns :not_found without raising", %{opts: o} do
    {:ok, id} = SecretKeeper.put({"site", 1}, "a", "password", "x", o)
    assert {:error, :not_found} = SecretKeeper.update(id, "y", [store: RaceStore] ++ o)
    assert {:error, :not_found} = SecretKeeper.fetch(id, o)
  end

  test "describe is authorised and denied attempts are audited", %{opts: o} do
    {:ok, id} = SecretKeeper.put({"site", 1}, "a", "password", "x", o)
    assert {:ok, _} = SecretKeeper.describe(id, o)
    assert {:error, :unauthorized} = SecretKeeper.describe(id, [actor: {"user", 1}] ++ o)

    assert {:error, :unauthorized} =
             SecretKeeper.put({"site", 1}, "b", "t", "x", [actor: :bob] ++ o)

    assert {:error, :unauthorized} = SecretKeeper.update(id, "y", [actor: :bob] ++ o)
    assert {:error, :unauthorized} = SecretKeeper.delete(id, [actor: :bob] ++ o)
    assert {:error, :unauthorized} = SecretKeeper.fetch(id, [actor: :bob] ++ o)

    rows = audits() |> Enum.drop(1) |> Enum.map(&{&1.action, &1.reason})

    assert rows == [
             {"denied", "describe"},
             {"denied", "put:b"},
             {"denied", "update"},
             {"denied", "delete"},
             {"fetch_failed", "unauthorized"}
           ]
  end

  test "orphans on an improper list returns :invalid", %{opts: o} do
    assert {:error, :invalid} = SecretKeeper.orphans("site", [1 | 2], o)
  end

  test "denied put audits with nil secret_id and the attempted name", %{opts: o} do
    assert {:error, :unauthorized} =
             SecretKeeper.put({"site", 1}, "b", "t", "x", [actor: :bob] ++ o)

    row = List.last(audits())
    assert row.action == "denied"
    assert row.secret_id == nil
    assert row.reason == "put:b"
  end

  test "describe and orphans emit telemetry", %{opts: o} do
    ref = make_ref()
    parent = self()

    :telemetry.attach_many(
      "d-#{inspect(ref)}",
      [[:secret_keeper, :describe, :stop], [:secret_keeper, :orphans, :stop]],
      fn n, _, m, _ -> send(parent, {ref, n, m}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach("d-#{inspect(ref)}") end)
    {:ok, id} = SecretKeeper.put({"site", 1}, "a", "password", "x", o)
    SecretKeeper.describe(id, o)
    SecretKeeper.orphans("site", [], o)
    assert_receive {^ref, [:secret_keeper, :describe, :stop], %{result: :ok}}
    assert_receive {^ref, [:secret_keeper, :orphans, :stop], %{result: :ok}}
  end

  test "failing touch never fails or poisons a fetch (inside and outside a transaction)", %{
    opts: o
  } do
    {:ok, id} = SecretKeeper.put({"site", 1}, "a", "password", "secret-v", o)
    bad = [store: BadTouchStore] ++ o

    capture_log(fn ->
      assert {:ok, v} = SecretKeeper.fetch(id, bad)
      assert Value.reveal(v) == "secret-v"

      assert {:ok, :fine} =
               TestRepo.transaction(fn ->
                 assert {:ok, _} = SecretKeeper.fetch(id, bad)
                 assert %Secret{} = TestRepo.get!(Secret, id)
                 :fine
               end)
    end)
  end

  test "unexpected store errors are normalised to :invalid", %{opts: o} do
    assert {:error, :invalid} =
             SecretKeeper.put({"site", 1}, "a", "password", "x", [store: WeirdErrStore] ++ o)
  end

  test "error telemetry keeps enriched metadata", %{opts: o} do
    {:ok, id} = SecretKeeper.put({"site", 1}, "a", "password", "x", o)
    ref = make_ref()
    parent = self()

    :telemetry.attach(
      "e-#{inspect(ref)}",
      [:secret_keeper, :fetch, :stop],
      fn _, _, m, _ -> send(parent, {ref, m}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach("e-#{inspect(ref)}") end)
    SecretKeeper.fetch(id, [actor: :bob] ++ o)
    assert_receive {^ref, %{result: :unauthorized, secret_id: ^id, owner_type: "site"}}
  end

  test "no plaintext leaks when touch fails", %{opts: o} do
    plain = "leak-me-0xBEEF"
    {:ok, id} = SecretKeeper.put({"site", 1}, "a", "password", plain, o)
    ref = make_ref()
    parent = self()

    :telemetry.attach_many(
      "x-#{inspect(ref)}",
      [[:secret_keeper, :fetch, :stop], [:secret_keeper, :fetch, :exception]],
      fn n, _, m, _ -> send(parent, {ref, n, m}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach("x-#{inspect(ref)}") end)
    log = capture_log(fn -> SecretKeeper.fetch(id, [store: BadTouchStore] ++ o) end)
    assert_receive {^ref, _, meta}
    for n <- [plain, Base.encode64(plain)], do: refute(log =~ n or inspect(meta) =~ n)
  end
end
