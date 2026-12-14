defmodule SecretKeeper.AuditSink.Ecto do
  @moduledoc """
  Default audit sink: inserts an `SecretKeeper.AuditEvent`. Failure is logged (action and secret
  id only) and swallowed; `record/2` never raises. Inside a transaction the insert runs under
  a savepoint so a failed insert does not abort the caller's transaction.

  Known limit: the audit row is written in the caller's transaction, so it is lost if the
  caller rolls back.
  """
  @behaviour SecretKeeper.AuditSink

  require Logger
  alias SecretKeeper.{AuditEvent, AuditSink}

  @savepoint "secret_keeper_audit"

  @impl true
  def record(event, opts) do
    try do
      do_record(event, opts)
    rescue
      _ -> warn(event)
    catch
      _, _ -> warn(event)
    end

    :ok
  end

  defp do_record(event, opts) do
    repo = Keyword.fetch!(opts, :repo)
    row = build(event)
    insert_opts = if p = opts[:prefix], do: [prefix: p], else: []

    if repo.in_transaction?() do
      with_savepoint(repo, row, insert_opts, event)
    else
      repo.insert!(row, insert_opts)
    end
  end

  defp with_savepoint(repo, row, insert_opts, event) do
    repo.query!("SAVEPOINT #{@savepoint}")

    try do
      repo.insert!(row, insert_opts)
      repo.query!("RELEASE SAVEPOINT #{@savepoint}")
    rescue
      _ ->
        _ = repo.query("ROLLBACK TO SAVEPOINT #{@savepoint}")
        warn(event)
    end
  end

  defp build(event) do
    %AuditEvent{
      secret_id: event[:secret_id],
      owner_type: opt_text(event[:owner_type]),
      owner_id: opt_text(event[:owner_id]),
      action: opt_text(event[:action]),
      actor: AuditSink.actor_text(event[:actor]),
      reason: opt_text(event[:reason]),
      inserted_at: DateTime.utc_now()
    }
  end

  defp opt_text(nil), do: nil
  defp opt_text(v), do: AuditSink.safe_text(v)

  defp warn(event) do
    event = if is_map(event), do: event, else: %{}

    Logger.warning(
      "secret_keeper audit write failed (action=#{AuditSink.safe_text(event[:action])} " <>
        "secret_id=#{AuditSink.safe_text(event[:secret_id])})"
    )
  end
end
