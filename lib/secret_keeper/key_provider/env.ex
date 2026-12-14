defmodule SecretKeeper.KeyProvider.Env do
  @moduledoc """
  Dev/test key provider. The environment variable (default `SECRET_KEEPER_KEYS`) holds the
  keyring text itself. Not for production: environment variables leak to child processes.
  """
  @behaviour SecretKeeper.KeyProvider

  require Logger
  alias SecretKeeper.KeyringFile

  @impl true
  def current_key_id(opts) do
    with {:ok, %{current: id}} <- load(opts), do: {:ok, id}
  end

  @impl true
  def current_key(opts) do
    with {:ok, %{current: id, keys: keys}} <- load(opts), do: {:ok, {id, Map.fetch!(keys, id)}}
  end

  @impl true
  def fetch_key(key_id, opts) do
    with {:ok, %{keys: keys}} <- load(opts) do
      case Map.fetch(keys, key_id) do
        {:ok, key} -> {:ok, key}
        :error -> {:error, :key_unavailable}
      end
    end
  end

  defp load(opts) do
    var = Keyword.get(opts, :var, "SECRET_KEEPER_KEYS")

    with text when is_binary(text) <- System.get_env(var),
         {:ok, ring} <- KeyringFile.parse(text) do
      {:ok, ring}
    else
      nil ->
        Logger.error("secret_keeper: environment variable #{var} is not set")
        {:error, :key_unavailable}

      {:error, reason} ->
        Logger.error("secret_keeper: keyring in #{var} refused: #{inspect(reason)}")
        {:error, :key_unavailable}
    end
  end
end
