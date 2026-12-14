defmodule SecretKeeper.KeyProvider.File do
  @moduledoc """
  Production key provider: a keyring file (see `SecretKeeper.KeyringFile`).

  Opts: `[path: "/etc/myapp/secrets.keyring"]`. The file is read on every call (no caching).
  A file that is not regular, is group/other accessible, is malformed or holds a short key is
  refused with `{:error, :key_unavailable}` and the reason is logged (path and reason only).
  The file's mode is never changed.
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
    path = Keyword.get(opts, :path)

    if is_binary(path) and path != "" do
      case KeyringFile.read(path) do
        {:ok, ring} ->
          {:ok, ring}

        {:error, reason} ->
          Logger.error("secret_keeper: keyring #{path} refused: #{describe(reason)}")
          {:error, :key_unavailable}
      end
    else
      Logger.error("secret_keeper: key provider File has no :path configured")
      {:error, :key_unavailable}
    end
  end

  defp describe({:mode, octal}), do: "mode #{octal} (group/other access; refusing, not fixing)"
  defp describe(other), do: inspect(other)
end
