defmodule ExSecrets.AuditSink do
  @moduledoc """
  Behaviour for recording every use of a secret. `record/2` always returns `:ok`: a failing
  sink must never fail or poison the caller. Events never carry secret material.
  """

  @type event :: %{
          optional(:secret_id) => String.t() | nil,
          optional(:owner_type) => String.t() | nil,
          optional(:owner_id) => term,
          required(:action) => String.t() | atom,
          required(:actor) => term,
          optional(:reason) => String.t() | atom | nil
        }

  @callback record(event, opts :: keyword) :: :ok

  @doc "Actor as audit text: `:system` -> \"system\", `{type, id}` -> \"type:id\", else \"unknown\"."
  @spec actor_text(term) :: String.t()
  def actor_text(:system), do: "system"

  def actor_text({type, id}) when is_binary(type) do
    type <> ":" <> to_string_or_unknown(id)
  end

  def actor_text(_), do: "unknown"

  defp to_string_or_unknown(id) do
    if String.Chars.impl_for(id), do: to_string(id), else: "unknown"
  end
end
