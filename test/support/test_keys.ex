defmodule ExSecrets.TestKeys do
  @moduledoc """
  Test-only key provider taking keys directly in opts: `[current: id, keys: %{id => key}]`.
  Use `config/1,2` to build a provider config tuple with fresh random keys.
  """
  @behaviour ExSecrets.KeyProvider

  @impl true
  def current_key_id(opts), do: {:ok, Keyword.fetch!(opts, :current)}

  @impl true
  def fetch_key(key_id, opts) do
    case Map.fetch(Keyword.fetch!(opts, :keys), key_id) do
      {:ok, key} -> {:ok, key}
      :error -> {:error, :key_unavailable}
    end
  end

  def config(ids \\ ["k1", "k2"], current \\ nil) do
    keys = Map.new(ids, &{&1, ExSecrets.Cipher.random_key()})
    {__MODULE__, current: current || hd(ids), keys: keys}
  end
end
