defmodule SecretKeeper.KeyProviderDispatchTest do
  use ExUnit.Case, async: false
  alias SecretKeeper.KeyProvider

  @key32 :binary.copy(<<7>>, 32)

  test "dispatch reads application config" do
    var = "SECRET_KEEPER_DISPATCH_#{System.unique_integer([:positive])}"
    System.put_env(var, "current e1\nkey e1 #{Base.encode64(@key32)}\n")
    prev = Application.fetch_env(:secret_keeper, :key_provider)

    on_exit(fn ->
      System.delete_env(var)

      case prev do
        {:ok, v} -> Application.put_env(:secret_keeper, :key_provider, v)
        :error -> Application.delete_env(:secret_keeper, :key_provider)
      end
    end)

    Application.put_env(:secret_keeper, :key_provider, {KeyProvider.Env, [var: var]})
    assert {:ok, "e1"} = KeyProvider.current()
    assert {:ok, @key32} = KeyProvider.fetch("e1")
    assert {:ok, {"e1", @key32}} = KeyProvider.current_key()
    assert {:ok, {"e1", @key32}} = KeyProvider.Env.current_key(var: var)
  end

  defmodule OnlyCurrentKey do
    @moduledoc false
    @behaviour SecretKeeper.KeyProvider
    @impl true
    def current_key_id(_), do: {:error, :key_unavailable}
    @impl true
    def fetch_key(_, opts), do: {:ok, Keyword.fetch!(opts, :key)}
    @impl true
    def current_key(opts), do: {:ok, {"only", Keyword.fetch!(opts, :key)}}
  end

  defmodule ShortCurrentKey do
    @moduledoc false
    @behaviour SecretKeeper.KeyProvider
    @impl true
    def current_key_id(_), do: {:ok, "s"}
    @impl true
    def fetch_key(_, _), do: {:ok, "short"}
    @impl true
    def current_key(_), do: {:ok, {"s", "short"}}
  end

  test "current_key prefers the provider callback and falls back to current + fetch" do
    assert {:ok, {"only", @key32}} = KeyProvider.current_key({OnlyCurrentKey, key: @key32})

    cfg = SecretKeeper.TestKeys.config(["a"])
    {_, opts} = cfg
    assert {:ok, {"a", key}} = KeyProvider.current_key(cfg)
    assert key == opts[:keys]["a"]

    ExUnit.CaptureLog.capture_log(fn ->
      assert {:error, :key_unavailable} = KeyProvider.current_key({ShortCurrentKey, []})
    end)

    assert {:error, :key_unavailable} = KeyProvider.current_key(:bogus)
  end

  test "seal reads the current key through current_key" do
    s = %SecretKeeper.Secret{
      id: Ecto.UUID.generate(),
      owner_type: "site",
      owner_id: "1",
      name: "n",
      secret_type: "t"
    }

    cfg = {OnlyCurrentKey, key: @key32}
    assert {:ok, sealed} = SecretKeeper.Envelope.seal(s, SecretKeeper.Value.wrap("x"), cfg)
    assert sealed.key_id == "only"
    assert {:ok, v} = SecretKeeper.Envelope.open(sealed, cfg)
    assert SecretKeeper.Value.reveal(v) == "x"

    p = SecretKeeper.Ecto.Encrypted.init(key_provider: cfg)
    assert {:ok, <<"ESv2", 4, "only", _::binary>>} = SecretKeeper.Ecto.Encrypted.dump("x", nil, p)
    assert :ok = SecretKeeper.key_status(key_provider: cfg)
  end
end
