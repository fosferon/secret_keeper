defmodule ExSecrets.Policy do
  @moduledoc "Authorisation behaviour. Hosts plug in their own; the default is `ExSecrets.Policy.SystemOnly`."

  @type action :: :put | :update | :fetch | :describe | :delete | :rewrap

  @callback authorize(actor :: term, action, meta :: map) :: :ok | {:error, :unauthorized}
end
