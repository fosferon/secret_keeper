defmodule ExSecretsTest do
  use ExSecrets.DataCase, async: false

  import ExUnit.CaptureLog
  alias ExSecrets.{AuditEvent, Secret, TestKeys, TestRepo, Value}

  setup do
    cfg = TestKeys.config()
    {:ok, opts: [repo: TestRepo, key_provider: cfg], cfg: cfg}
  end

  defp audits, do: TestRepo.all(AuditEvent) |> Enum.sort_by(& &1.id)

  test "put then fetch reveals binary and map", %{opts: opts} do
    assert {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "hunter2", opts)
    assert {:ok, %Value{} = v} = ExSecrets.fetch(id, opts)
    assert Value.reveal(v) == "hunter2"

    assert {:ok, id2} = ExSecrets.put({"site", 1}, "api", "token", %{"a" => "b"}, opts)
    assert {:ok, v} = ExSecrets.fetch(id2, opts)
    assert Value.reveal(v) == %{"a" => "b"}

    assert %{owner_id: "1"} = TestRepo.get!(Secret, id)
    assert %{use_count: 1} = TestRepo.get!(Secret, id)

    assert ["create", "create", "fetch", "fetch"] |> Enum.sort() ==
             audits() |> Enum.map(& &1.action) |> Enum.sort()
  end

  test "invalid input returns :invalid and never raises", %{opts: opts} do
    assert {:error, :invalid} = ExSecrets.put({"site", 1}, "smtp", "password", 5, opts)
    assert {:error, :invalid} = ExSecrets.put({"site", 1}, "smtp", "password", %URI{}, opts)
    assert {:error, :invalid} = ExSecrets.put({"site", %URI{}}, "smtp", "password", "x", opts)
    assert {:error, :invalid} = ExSecrets.put(:bad, "smtp", "password", "x", opts)
    assert {:error, :invalid} = ExSecrets.put({"site", 1}, "Bad Name", "password", "x", opts)
    assert {:error, :invalid} = ExSecrets.put({"site", 1}, "smtp", "password", "x", [])
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "x", opts)
    assert {:error, :invalid} = ExSecrets.update(id, 5, opts)
    assert {:error, :invalid} = ExSecrets.update(id, %URI{}, opts)
    assert {:ok, v} = ExSecrets.fetch(id, opts)
    assert Value.reveal(v) == "x"
  end

  test "second put with same owner+name conflicts, first intact", %{opts: opts} do
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "first", opts)
    assert {:error, :conflict} = ExSecrets.put({"site", 1}, "smtp", "password", "second", opts)
    assert {:ok, v} = ExSecrets.fetch(id, opts)
    assert Value.reveal(v) == "first"
  end

  test "non-system actor is unauthorized and audited", %{opts: opts} do
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "x", opts)
    assert {:error, :unauthorized} = ExSecrets.fetch(id, [actor: {"user", 1}] ++ opts)
    row = List.last(audits())
    assert row.action == "fetch_failed"
    assert row.reason == "unauthorized"
    assert row.actor == "user:1"
    assert row.secret_id == id
    assert %{use_count: 0} = TestRepo.get!(Secret, id)

    assert {:error, :unauthorized} =
             ExSecrets.put({"site", 1}, "n", "t", "x", [actor: :bob] ++ opts)

    assert {:error, :unauthorized} = ExSecrets.update(id, "y", [actor: :bob] ++ opts)
    assert {:error, :unauthorized} = ExSecrets.delete(id, [actor: :bob] ++ opts)
    assert %Secret{} = TestRepo.get!(Secret, id)
  end

  test "key removed from keyring -> :key_unavailable, audited, no raise", %{opts: opts} do
    {:ok, _} = ExSecrets.put({"site", 1}, "smtp", "password", "x", opts)
    only_b = {TestKeys, current: "b", keys: %{"b" => ExSecrets.Cipher.random_key()}}
    sealed_a = {TestKeys, current: "a", keys: %{"a" => ExSecrets.Cipher.random_key()}}

    {:ok, id_a} =
      ExSecrets.put({"site", 2}, "smtp", "password", "x", repo: TestRepo, key_provider: sealed_a)

    assert {:error, :key_unavailable} =
             ExSecrets.fetch(id_a, repo: TestRepo, key_provider: only_b)

    row = List.last(audits())
    assert row.action == "fetch_failed"
    assert row.reason == "key_unavailable"
  end

  test "tampered row fails decryption and is audited", %{opts: opts} do
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "x", opts)
    TestRepo.query!("UPDATE ex_secrets SET owner_id = '9' WHERE id = $1", [Ecto.UUID.dump!(id)])
    assert {:error, :decryption_failed} = ExSecrets.fetch(id, opts)
    assert List.last(audits()).reason == "decryption_failed"
  end

  test "unknown id -> :not_found", %{opts: opts} do
    assert {:error, :not_found} = ExSecrets.fetch(Ecto.UUID.generate(), opts)
    assert {:error, :not_found} = ExSecrets.fetch("garbage", opts)
    assert {:error, :not_found} = ExSecrets.describe(Ecto.UUID.generate(), opts)
    assert {:error, :not_found} = ExSecrets.delete(Ecto.UUID.generate(), opts)
    assert {:error, :not_found} = ExSecrets.update(Ecto.UUID.generate(), "x", opts)
  end

  test "describe has no value or crypto fields", %{opts: opts} do
    {:ok, id} =
      ExSecrets.put({"site", 1}, "smtp", "password", "x", [metadata: %{"host" => "h"}] ++ opts)

    assert {:ok, d} = ExSecrets.describe(id, opts)

    assert Enum.sort(Map.keys(d)) ==
             Enum.sort(
               ~w(id owner_type owner_id name secret_type key_id key_available metadata use_count last_used_at inserted_at updated_at)a
             )

    assert d.metadata == %{"host" => "h"}
    assert d.key_id == "k1"
  end

  test "update re-encrypts with new DEK and IVs", %{opts: opts} do
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "old", opts)
    before = TestRepo.get!(Secret, id)
    assert {:ok, ^id} = ExSecrets.update(id, "new", opts)
    after_ = TestRepo.get!(Secret, id)
    assert before.ciphertext != after_.ciphertext
    assert before.wrapped_dek != after_.wrapped_dek
    assert before.iv != after_.iv
    assert {:ok, v} = ExSecrets.fetch(id, opts)
    assert Value.reveal(v) == "new"
    assert "update" in Enum.map(audits(), & &1.action)
  end

  test "delete then fetch is :not_found", %{opts: opts} do
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "x", opts)
    assert :ok = ExSecrets.delete(id, opts)
    assert {:error, :not_found} = ExSecrets.fetch(id, opts)
    assert "delete" in Enum.map(audits(), & &1.action)
  end

  test "orphans lists only secrets whose owner id is not listed", %{opts: opts} do
    {:ok, _} = ExSecrets.put({"site", 1}, "a", "password", "x", opts)
    {:ok, id2} = ExSecrets.put({"site", 2}, "a", "password", "x", opts)
    {:ok, _} = ExSecrets.put({"other", 3}, "a", "password", "x", opts)
    assert {:ok, [%{id: ^id2, owner_id: "2"}]} = ExSecrets.orphans("site", [1], opts)
    assert {:ok, []} = ExSecrets.orphans("site", [1, "2"], opts)
  end

  test "audit failure does not break put/fetch or poison the transaction", %{opts: opts} do
    TestRepo.query!("DROP TABLE ex_secrets_audit")

    capture_log(fn ->
      assert {:ok, {:ok, id}} =
               TestRepo.transaction(fn ->
                 {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "x", opts)
                 assert {:ok, v} = ExSecrets.fetch(id, opts)
                 assert Value.reveal(v) == "x"
                 {:ok, id}
               end)

      assert %Secret{} = TestRepo.get!(Secret, id)
    end)
  end

  test "config is resolved per call from application env", %{cfg: cfg} do
    Application.put_env(:ex_secrets, :repo, TestRepo)
    Application.put_env(:ex_secrets, :key_provider, cfg)

    on_exit(fn ->
      Application.delete_env(:ex_secrets, :repo)
      Application.delete_env(:ex_secrets, :key_provider)
    end)

    assert {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "x")
    assert {:ok, _} = ExSecrets.fetch(id)
  end

  test "telemetry span events with restricted metadata", %{opts: opts} do
    ref = make_ref()
    parent = self()

    :telemetry.attach_many(
      "t-#{inspect(ref)}",
      [[:ex_secrets, :put, :stop], [:ex_secrets, :fetch, :stop], [:ex_secrets, :fetch, :start]],
      fn name, _m, meta, _ -> send(parent, {ref, name, meta}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach("t-#{inspect(ref)}") end)
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "x", opts)

    assert_receive {^ref, [:ex_secrets, :put, :stop],
                    %{result: :ok, action: :put, owner_type: "site"} = m}

    assert Enum.sort(Map.keys(Map.delete(m, :telemetry_span_context))) == [
             :action,
             :owner_type,
             :result,
             :secret_id
           ]

    _ = ExSecrets.fetch(id, opts)
    assert_receive {^ref, [:ex_secrets, :fetch, :start], _}
    assert_receive {^ref, [:ex_secrets, :fetch, :stop], %{result: :ok, secret_id: ^id}}
    _ = ExSecrets.fetch(id, [actor: :nobody] ++ opts)
    assert_receive {^ref, [:ex_secrets, :fetch, :stop], %{result: :unauthorized}}
  end

  test "plaintext never appears in logs, telemetry or audit rows", %{opts: opts} do
    plain = "s3cr3t-PLAIN-0xDEADBEEF"
    map = %{"password" => plain}
    needles = [plain, Base.encode64(plain), Jason.encode!(plain), Jason.encode!(map)]
    ref = make_ref()
    parent = self()

    events =
      for a <- [:put, :update, :fetch, :delete],
          s <- [:start, :stop, :exception],
          do: [:ex_secrets, a, s]

    :telemetry.attach_many(
      "leak-#{inspect(ref)}",
      events,
      fn n, m, meta, _ -> send(parent, {ref, n, m, meta}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach("leak-#{inspect(ref)}") end)

    log =
      capture_log(fn ->
        {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", plain, opts)
        {:ok, _} = ExSecrets.update(id, map, opts)
        {:ok, _} = ExSecrets.fetch(id, opts)
        {:error, _} = ExSecrets.fetch(id, [actor: :nobody] ++ opts)

        {:error, _} =
          ExSecrets.fetch(id, repo: TestRepo, key_provider: {TestKeys, current: "z", keys: %{}})

        :ok = ExSecrets.delete(id, opts)

        # raising-input paths: unencodable map payloads must never raise or leak
        {:error, :invalid} = ExSecrets.put({"site", 1}, "bad", "password", %{{plain} => 1}, opts)
        {:ok, id2} = ExSecrets.put({"site", 1}, "ok2", "password", "x", opts)
        {:error, :invalid} = ExSecrets.update(id2, %{"k" => {plain}}, opts)
      end)

    captured = drain(ref, [])
    assert captured != []
    rows = inspect(TestRepo.all(AuditEvent), limit: :infinity)

    for n <- needles do
      refute log =~ n
      refute inspect(captured, limit: :infinity) =~ n
      refute rows =~ n
    end
  end

  test "unencodable map values return :invalid without an :exception event", %{opts: opts} do
    ref = make_ref()
    parent = self()

    :telemetry.attach_many(
      "c1-#{inspect(ref)}",
      [[:ex_secrets, :put, :exception], [:ex_secrets, :update, :exception]],
      fn n, _, m, _ -> send(parent, {ref, n, m}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach("c1-#{inspect(ref)}") end)

    log =
      capture_log(fn ->
        assert {:error, :invalid} =
                 ExSecrets.put({"site", 1}, "smtp", "password", %{{"hunter2"} => 1}, opts)

        {:ok, id} = ExSecrets.put({"site", 1}, "api", "token", "x", opts)
        assert {:error, :invalid} = ExSecrets.update(id, %{{"hunter2"} => 1}, opts)
        assert {:error, :invalid} = ExSecrets.update(id, %{"k" => {"hunter2"}}, opts)
        assert {:ok, v} = ExSecrets.fetch(id, opts)
        assert Value.reveal(v) == "x"
      end)

    refute_receive {^ref, _, _}
    refute log =~ "hunter2"
    refute inspect(TestRepo.all(AuditEvent), limit: :infinity) =~ "hunter2"
  end

  test "a conflicting put inside a caller's transaction does not abort it", %{opts: opts} do
    assert {:ok, :committed} =
             TestRepo.transaction(fn ->
               {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "a", opts)

               assert {:error, :conflict} =
                        ExSecrets.put({"site", 1}, "smtp", "password", "b", opts)

               assert {:ok, v} = ExSecrets.fetch(id, opts)
               assert Value.reveal(v) == "a"
               :committed
             end)

    assert [%{name: "smtp"}] = TestRepo.all(Secret)
  end

  test "key_status reports whether the current key is usable, without decrypt or audit", %{
    opts: opts
  } do
    {:ok, _} = ExSecrets.put({"site", 1}, "smtp", "password", "a", opts)
    before = length(audits())
    assert :ok = ExSecrets.key_status(opts)

    # the current key id resolves but its key is missing from the ring
    assert {:error, :key_unavailable} =
             ExSecrets.key_status(key_provider: {TestKeys, current: "k9", keys: %{}})

    assert {:error, :key_unavailable} = ExSecrets.key_status(key_provider: :bogus)

    log =
      capture_log(fn ->
        assert {:error, :key_unavailable} = ExSecrets.key_status([])
      end)

    assert log =~ "ex_secrets: no :key_provider configured"
    assert length(audits()) == before
  end

  test "describe reports key_available without decrypting, auditing or touching", %{
    opts: opts
  } do
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "a", opts)
    before = length(audits())
    assert {:ok, %{key_available: true, use_count: 0}} = ExSecrets.describe(id, opts)

    gone = Keyword.put(opts, :key_provider, {TestKeys, current: "z", keys: %{}})
    assert {:ok, %{key_available: false}} = ExSecrets.describe(id, gone)
    assert %{use_count: 0, last_used_at: nil} = TestRepo.get!(Secret, id)
    assert length(audits()) == before
  end

  test "fetch logs a warning with secret id and reason on crypto failures", %{opts: opts} do
    {:ok, id} = ExSecrets.put({"site", 1}, "smtp", "password", "hunter2", opts)
    gone = Keyword.put(opts, :key_provider, {TestKeys, current: "z", keys: %{}})

    log = capture_log(fn -> assert {:error, :key_unavailable} = ExSecrets.fetch(id, gone) end)
    assert log =~ "ex_secrets fetch failed (secret_id=#{id} reason=key_unavailable)"

    TestRepo.query!("UPDATE ex_secrets SET tag = $1", [:binary.copy(<<0>>, 16)])
    log = capture_log(fn -> assert {:error, :decryption_failed} = ExSecrets.fetch(id, opts) end)
    assert log =~ "ex_secrets fetch failed (secret_id=#{id} reason=decryption_failed)"
    refute log =~ "hunter2"

    log =
      capture_log(fn -> {:error, :unauthorized} = ExSecrets.fetch(id, [actor: :bob] ++ opts) end)

    refute log =~ "fetch failed"
  end

  defp drain(ref, acc) do
    receive do
      {^ref, n, m, meta} -> drain(ref, [{n, m, meta} | acc])
    after
      0 -> acc
    end
  end
end
