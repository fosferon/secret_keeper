defmodule SecretKeeper.AuditSink do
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

  @doc """
  Actor as audit text: `:system` -> "system", `{type, id}` (binary or atom type) -> "type:id",
  anything else -> "unknown". An unprintable or nil id becomes "unknown".
  """
  @spec actor_text(term) :: String.t()
  def actor_text(:system), do: "system"

  def actor_text({type, id}) when is_binary(type) or (is_atom(type) and not is_nil(type)) do
    to_string(type) <> ":" <> safe_text(id)
  end

  def actor_text(_), do: "unknown"

  @doc "Total stringifier: binary as-is, atom/number via `to_string/1`, anything else \"unknown\"."
  @spec safe_text(term) :: String.t()
  def safe_text(v) when is_binary(v), do: v
  def safe_text(nil), do: "unknown"
  def safe_text(v) when is_atom(v) or is_number(v), do: to_string(v)
  def safe_text(_), do: "unknown"
end
