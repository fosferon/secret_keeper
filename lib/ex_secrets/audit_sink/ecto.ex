defmodule ExSecrets.AuditSink.Ecto do
  @moduledoc """
  Default audit sink: inserts an `ExSecrets.AuditEvent`. Failure is logged (action and secret
  id only) and swallowed. Inside a transaction the insert runs under a savepoint so a failed
  insert does not abort the caller's transaction.
  """
  @behaviour ExSecrets.AuditSink

  require Logger
  alias ExSecrets.{AuditEvent, AuditSink}

  @savepoint "ex_secrets_audit"

  @impl true
  def record(event, opts) do
    repo = Keyword.fetch!(opts, :repo)
    row = build(event)
    insert_opts = if p = opts[:prefix], do: [prefix: p], else: []

    if repo.in_transaction?() do
      with_savepoint(repo, row, insert_opts, event)
    else
      attempt(repo, row, insert_opts, event)
    end

    :ok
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

  defp attempt(repo, row, insert_opts, event) do
    repo.insert!(row, insert_opts)
  rescue
    _ -> warn(event)
  end

  defp build(event) do
    %AuditEvent{
      secret_id: event[:secret_id],
      owner_type: event[:owner_type],
      owner_id: if(event[:owner_id], do: to_string(event[:owner_id])),
      action: if(event[:action], do: to_string(event[:action])),
      actor: AuditSink.actor_text(event[:actor]),
      reason: if(event[:reason], do: to_string(event[:reason])),
      inserted_at: DateTime.utc_now()
    }
  end

  defp warn(event) do
    Logger.warning(
      "ex_secrets audit write failed (action=#{event[:action]} secret_id=#{event[:secret_id]})"
    )
  end
end
