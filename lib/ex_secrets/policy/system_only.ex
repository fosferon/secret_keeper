defmodule ExSecrets.Policy.SystemOnly do
  @moduledoc "Allows every action for `:system` and refuses every other actor."
  @behaviour ExSecrets.Policy

  @impl true
  def authorize(:system, _action, _meta), do: :ok
  def authorize(_actor, _action, _meta), do: {:error, :unauthorized}
end
