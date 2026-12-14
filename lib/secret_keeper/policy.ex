defmodule SecretKeeper.Policy do
  @moduledoc "Authorisation behaviour. Hosts plug in their own; the default is `SecretKeeper.Policy.SystemOnly`."

  @type action :: :put | :update | :fetch | :describe | :delete | :rewrap

  @callback authorize(actor :: term, action, meta :: map) :: :ok | {:error, :unauthorized}
end
