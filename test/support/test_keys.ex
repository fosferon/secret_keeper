defmodule SecretKeeper.TestKeys do
  @moduledoc """
  Test-only key provider taking keys directly in opts: `[current: id, keys: %{id => key}]`.
  Use `config/1,2` to build a provider config tuple with fresh random keys.
  """
  @behaviour SecretKeeper.KeyProvider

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
    keys = Map.new(ids, &{&1, SecretKeeper.Cipher.random_key()})
    {__MODULE__, current: current || hd(ids), keys: keys}
  end
end

defmodule SecretKeeper.TestKeys.Short do
  @moduledoc "Test-only provider returning a key of the wrong length."
  @behaviour SecretKeeper.KeyProvider

  @key :binary.copy("S", 16)
  def key, do: @key

  @impl true
  def current_key_id(_), do: {:ok, "short"}
  @impl true
  def fetch_key(_, _), do: {:ok, @key}
end
