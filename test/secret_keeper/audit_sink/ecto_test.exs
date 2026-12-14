defmodule SecretKeeper.AuditSink.EctoTest do
  use SecretKeeper.DataCase

  import ExUnit.CaptureLog

  alias SecretKeeper.{AuditEvent, AuditSink, Envelope, Secret, Store, TestKeys, Value}

  @opts [repo: TestRepo]

  defp event(actor, extra \\ %{}) do
    Map.merge(
      %{
        secret_id: Ecto.UUID.generate(),
        owner_type: "site",
        owner_id: "7",
        action: "fetch",
        actor: actor,
        reason: "send mail"
      },
      extra
    )
  end

  test "writes an audit row" do
    e = event(:system)
    assert :ok = AuditSink.Ecto.record(e, @opts)
    row = TestRepo.get_by!(AuditEvent, secret_id: e.secret_id)
    assert row.action == "fetch"
    assert row.actor == "system"
    assert row.owner_type == "site"
    assert row.owner_id == "7"
    assert row.reason == "send mail"
    assert %DateTime{} = row.inserted_at
  end

  test "actor text" do
    for {actor, text} <- [
          {:system, "system"},
          {{"user", 12}, "user:12"},
          {{"user", "ab"}, "user:ab"},
          {{:user, 1}, "user:1"},
          {{"user", nil}, "user:unknown"},
          {{"user", {1, 2}}, "user:unknown"},
          {{nil, 1}, "unknown"},
          {"someone", "unknown"},
          {nil, "unknown"},
          {%{id: 1}, "unknown"}
        ] do
      e = event(actor)
      assert :ok = AuditSink.Ecto.record(e, @opts)
      assert TestRepo.get_by!(AuditEvent, secret_id: e.secret_id).actor == text
    end
  end

  test "a missing audit table does not fail or poison the caller's transaction" do
    TestRepo.query!("DROP TABLE secret_keeper_audit")

    log =
      capture_log(fn ->
        result =
          TestRepo.transaction(fn ->
            e = event(:system, %{reason: "TOPSECRETVALUE"})
            assert :ok = AuditSink.Ecto.record(e, @opts)

            s = %Secret{
              id: Ecto.UUID.generate(),
              owner_type: "site",
              owner_id: "1",
              name: "smtp",
              secret_type: "password"
            }

            {:ok, sealed} = Envelope.seal(s, Value.wrap("pw"), TestKeys.config())
            {:ok, ins} = Store.Ecto.insert(Secret.changeset(sealed, %{}), @opts)
            ins.id
          end)

        assert {:ok, id} = result
        assert {:ok, _} = Store.Ecto.get(id, @opts)
      end)

    assert log =~ "audit"
    assert log =~ "fetch"
    refute log =~ "TOPSECRETVALUE"
    refute log =~ "relation"
  end

  test "outside a transaction a failure is also swallowed and logged" do
    # an event the insert rejects (null action) must be swallowed too
    log =
      capture_log(fn ->
        assert :ok = AuditSink.Ecto.record(%{action: nil, actor: :system}, @opts)
      end)

    assert log =~ "audit"
  end

  test "never raises on unprintable fields" do
    log =
      capture_log(fn ->
        assert :ok =
                 AuditSink.Ecto.record(
                   %{action: {:fetch, 1}, actor: :system, secret_id: {:x, 1}, owner_type: "site"},
                   @opts
                 )

        assert :ok = AuditSink.Ecto.record(%{action: "fetch", actor: :system, reason: {1}}, @opts)
        assert :ok = AuditSink.Ecto.record(:garbage, @opts)
      end)

    assert log =~ "audit"
  end

  test "an already-aborted caller transaction is swallowed with a warning" do
    log =
      capture_log(fn ->
        TestRepo.transaction(fn ->
          try do
            TestRepo.query!("SELECT * FROM no_such_table_xyz")
          rescue
            _ -> :ok
          end

          assert :ok = AuditSink.Ecto.record(event(:system), @opts)
          TestRepo.rollback(:done)
        end)
      end)

    assert log =~ "audit"
  end
end
