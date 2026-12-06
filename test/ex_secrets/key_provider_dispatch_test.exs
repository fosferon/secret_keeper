defmodule ExSecrets.KeyProviderDispatchTest do
  use ExUnit.Case, async: false
  alias ExSecrets.KeyProvider

  @key32 :binary.copy(<<7>>, 32)

  test "dispatch reads application config" do
    var = "EX_SECRETS_DISPATCH_#{System.unique_integer([:positive])}"
    System.put_env(var, "current e1\nkey e1 #{Base.encode64(@key32)}\n")
    prev = Application.fetch_env(:ex_secrets, :key_provider)

    on_exit(fn ->
      System.delete_env(var)

      case prev do
        {:ok, v} -> Application.put_env(:ex_secrets, :key_provider, v)
        :error -> Application.delete_env(:ex_secrets, :key_provider)
      end
    end)

    Application.put_env(:ex_secrets, :key_provider, {KeyProvider.Env, [var: var]})
    assert {:ok, "e1"} = KeyProvider.current()
    assert {:ok, @key32} = KeyProvider.fetch("e1")
  end
end
