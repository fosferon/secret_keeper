defmodule ExSecrets.KeyProvider do
  @moduledoc """
  Behaviour for master-key (KEK) providers, plus dispatch helpers.

  Hosts configure `config :ex_secrets, :key_provider, {module, opts}`. Every failure is
  `{:error, :key_unavailable}`; providers log the reason, never key material.
  """

  @callback current_key_id(opts :: keyword) :: {:ok, String.t()} | {:error, :key_unavailable}
  @callback fetch_key(key_id :: String.t(), opts :: keyword) ::
              {:ok, <<_::256>>} | {:error, :key_unavailable}

  @type config :: {module(), keyword()}

  @spec current(config() | nil) :: {:ok, String.t()} | {:error, :key_unavailable}
  def current(config \\ nil) do
    case resolve(config) do
      {mod, opts} -> mod.current_key_id(opts)
      nil -> {:error, :key_unavailable}
    end
  end

  @spec fetch(String.t(), config() | nil) :: {:ok, <<_::256>>} | {:error, :key_unavailable}
  def fetch(key_id, config \\ nil) do
    case resolve(config) do
      {mod, opts} -> validate_key(mod, mod.fetch_key(key_id, opts))
      nil -> {:error, :key_unavailable}
    end
  end

  defp validate_key(_mod, {:ok, <<_::256>> = key}), do: {:ok, key}

  defp validate_key(mod, {:ok, _}) do
    require Logger
    Logger.error("ex_secrets: key provider #{inspect(mod)} returned an invalid key length")
    {:error, :key_unavailable}
  end

  defp validate_key(_mod, _), do: {:error, :key_unavailable}

  defp resolve({mod, opts}) when is_atom(mod) and is_list(opts), do: {mod, opts}
  defp resolve(nil), do: normalize_config(Application.get_env(:ex_secrets, :key_provider))
  defp resolve(_), do: nil

  defp normalize_config({mod, opts}) when is_atom(mod) and is_list(opts), do: {mod, opts}
  defp normalize_config(_), do: nil
end
