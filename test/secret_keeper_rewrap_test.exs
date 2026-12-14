defmodule SecretKeeperRewrapTest do
  use SecretKeeper.DataCase, async: false

  import ExUnit.CaptureLog
  alias SecretKeeper.{AuditEvent, Cipher, Secret, TestKeys, TestRepo, Value}

  defmodule StaleListStore do
    @moduledoc false
    @behaviour SecretKeeper.Store
    alias SecretKeeper.Store.Ecto, as: S
    defdelegate get(id, o), to: S
    defdelegate get_by_owner_name(a, b, c, o), to: S
    defdelegate insert(c, o), to: S
    defdelegate update(c, o), to: S
    defdelegate delete(s, o), to: S
    defdelegate touch(s, o), to: S
    defdelegate list_by_owner_type(t, o), to: S
    defdelegate transaction(f, o), to: S
    defdelegate get_for_update(id, o), to: S

    # Takes the listing snapshot, then lets an update land before rewrap loads each row.
    def list_by_key_id(k, o) do
      {:ok, rows} = S.list_by_key_id(k, o)

      for r <- rows,
          do:
            {:ok, _} =
              SecretKeeper.update(r.id, "updated", repo: o[:repo], key_provider: Process.get(:kp))

      {:ok, rows}
    end
  end

  defmodule FailSecondStore do
    @moduledoc false
    @behaviour SecretKeeper.Store
    alias SecretKeeper.Store.Ecto, as: S
    defdelegate get(id, o), to: S
    defdelegate get_by_owner_name(a, b, c, o), to: S
    defdelegate insert(c, o), to: S
    defdelegate delete(s, o), to: S
    defdelegate touch(s, o), to: S
    defdelegate list_by_owner_type(t, o), to: S
    defdelegate list_by_key_id(k, o), to: S
    defdelegate transaction(f, o), to: S
    defdelegate get_for_update(id, o), to: S

    def update(cs, o) do
      n = Process.get(:updates, 0)
      Process.put(:updates, n + 1)
      if n == 1, do: {:error, :conflict}, else: S.update(cs, o)
    end
  end

  setup do
    a = Cipher.random_key()
    b = Cipher.random_key()
    both = {TestKeys, current: "a", keys: %{"a" => a, "b" => b}}
    only_b = {TestKeys, current: "b", keys: %{"b" => b}}
    only_a = {TestKeys, current: "a", keys: %{"a" => a}}

    {:ok, o: [repo: TestRepo, key_provider: both], both: both, only_a: only_a, only_b: only_b}
  end

  defp audits, do: TestRepo.all(AuditEvent) |> Enum.sort_by(& &1.id)

  defp put(o, owner_id, key_provider \\ nil) do
    o = if key_provider, do: Keyword.put(o, :key_provider, key_provider), else: o
    {:ok, id} = SecretKeeper.put({"site", owner_id}, "smtp", "password", "pw#{owner_id}", o)
    id
  end

  test "rewrap moves every row, leaves payload bytes untouched, is idempotent", ctx do
    %{o: o, only_b: only_b} = ctx
    ids = for n <- 1..3, do: put(o, n)
    other = put(o, 4, {TestKeys, current: "b", keys: elem(o[:key_provider], 1)[:keys]})
    before = Map.new(ids, &{&1, TestRepo.get!(Secret, &1)})

    assert {:ok, 3} = SecretKeeper.rewrap("a", "b", o)

    for id <- ids do
      row = TestRepo.get!(Secret, id)
      assert row.key_id == "b"

      assert {row.ciphertext, row.iv, row.tag} ==
               {before[id].ciphertext, before[id].iv, before[id].tag}

      refute row.wrapped_dek == before[id].wrapped_dek
    end

    for {id, n} <- Enum.zip(ids ++ [other], 1..4) do
      assert {:ok, v} = SecretKeeper.fetch(id, repo: TestRepo, key_provider: only_b)
      assert Value.reveal(v) == "pw#{n}"
    end

    assert {:ok, 0} = SecretKeeper.rewrap("a", "b", o)

    rewraps = Enum.filter(audits(), &(&1.action == "rewrap"))
    assert length(rewraps) == 3
    assert Enum.all?(rewraps, &(&1.actor == "system" and &1.secret_id in ids))
  end

  test "target key missing -> :key_unavailable and nothing changed", ctx do
    %{o: o, only_a: only_a} = ctx
    id = put(o, 1)
    before = TestRepo.get!(Secret, id)
    assert {:error, :key_unavailable} = SecretKeeper.rewrap("a", "zz", o)
    assert {:error, :key_unavailable} = SecretKeeper.rewrap("a", "b", [key_provider: only_a] ++ o)
    assert TestRepo.get!(Secret, id).wrapped_dek == before.wrapped_dek
    assert Enum.all?(audits(), &(&1.action != "rewrap"))
  end

  test "validates ids and treats from == to as a no-op", %{o: o} do
    id = put(o, 1)
    before = TestRepo.get!(Secret, id)
    assert {:ok, 0} = SecretKeeper.rewrap("a", "a", o)
    assert {:error, :invalid} = SecretKeeper.rewrap("A", "b", o)
    assert {:error, :invalid} = SecretKeeper.rewrap("a", "", o)
    assert {:error, :invalid} = SecretKeeper.rewrap(:a, "b", o)
    assert {:error, :invalid} = SecretKeeper.rewrap("a", String.duplicate("b", 33), o)
    assert {:error, :invalid} = SecretKeeper.rewrap("a", "b", [])
    assert TestRepo.get!(Secret, id).wrapped_dek == before.wrapped_dek
  end

  test "policy runs before any write and a denial is audited", %{o: o} do
    id = put(o, 1)
    before = TestRepo.get!(Secret, id)
    assert {:error, :unauthorized} = SecretKeeper.rewrap("a", "b", [actor: :bob] ++ o)
    assert TestRepo.get!(Secret, id).wrapped_dek == before.wrapped_dek
    row = List.last(audits())

    assert {row.action, row.reason, row.actor, row.secret_id} ==
             {"denied", "rewrap", "unknown", nil}
  end

  test "an update landing between listing and rewrap leaves the secret openable", ctx do
    %{o: o, only_b: only_b} = ctx
    id = put(o, 1)
    Process.put(:kp, o[:key_provider])
    racy = [store: StaleListStore] ++ o

    assert {:ok, 1} = SecretKeeper.rewrap("a", "b", racy)
    assert {:ok, v} = SecretKeeper.fetch(id, repo: TestRepo, key_provider: only_b)
    assert Value.reveal(v) == "updated"
  end

  test "a row re-sealed under a third key during the run is left alone", ctx do
    %{o: o} = ctx
    c = Cipher.random_key()
    {TestKeys, kopts} = o[:key_provider]
    keys = Map.put(kopts[:keys], "c", c)
    all = {TestKeys, current: "a", keys: keys}
    on_c = {TestKeys, current: "c", keys: keys}
    o = Keyword.put(o, :key_provider, all)
    id = put(o, 1)
    Process.put(:kp, on_c)

    assert {:ok, 0} = SecretKeeper.rewrap("a", "b", [store: StaleListStore] ++ o)
    assert TestRepo.get!(Secret, id).key_id == "c"
    assert {:ok, v} = SecretKeeper.fetch(id, o)
    assert Value.reveal(v) == "updated"
  end

  test "stops at the first failing row with a partial count", %{o: o} do
    for n <- 1..3, do: put(o, n)

    assert {:error, {:partial, 1, :conflict}} =
             SecretKeeper.rewrap("a", "b", [store: FailSecondStore] ++ o)

    assert TestRepo.aggregate(Secret, :count) == 3
    assert length(Enum.filter(audits(), &(&1.action == "rewrap"))) == 1
    assert Enum.count(TestRepo.all(Secret), &(&1.key_id == "b")) == 1
  end

  test "a corrupt row is a partial failure carrying only an atom", %{o: o} do
    id = put(o, 1)

    TestRepo.query!("UPDATE secret_keeper SET owner_id = '9' WHERE id = $1", [Ecto.UUID.dump!(id)])

    log = capture_log(fn -> assert {:ok, 1} = SecretKeeper.rewrap("a", "b", o) end)
    # the wrap AAD binds id and key_id only, so an owner edit does not stop a rewrap ...
    refute log =~ "pw1"
    # ... but a damaged wrapped DEK does
    TestRepo.query!("UPDATE secret_keeper SET key_id = 'a', wrapped_dek = $2 WHERE id = $1", [
      Ecto.UUID.dump!(id),
      :binary.copy(<<0>>, 32)
    ])

    log =
      capture_log(fn ->
        assert {:error, {:partial, 0, :decryption_failed}} = SecretKeeper.rewrap("a", "b", o)
      end)

    assert log =~ id
    assert log =~ "decryption_failed"
    row = List.last(audits())
    assert {row.action, row.secret_id, row.reason} == {"rewrap_failed", id, "decryption_failed"}
  end

  test "rewrap emits telemetry", %{o: o} do
    put(o, 1)
    ref = make_ref()
    me = self()

    :telemetry.attach(
      "rw-#{inspect(ref)}",
      [:secret_keeper, :rewrap, :stop],
      fn _, _, meta, _ -> send(me, {ref, meta}) end,
      nil
    )

    SecretKeeper.rewrap("a", "b", o)
    assert_receive {^ref, %{action: :rewrap, result: :ok}}
    :telemetry.detach("rw-#{inspect(ref)}")
  end
end
