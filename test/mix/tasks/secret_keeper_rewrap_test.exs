defmodule Mix.Tasks.SecretKeeper.RewrapTest do
  use SecretKeeper.DataCase, async: false
  alias SecretKeeper.{Cipher, Secret, TestKeys, TestRepo, Value}

  setup do
    Mix.shell(Mix.Shell.Process)
    old = Application.get_all_env(:secret_keeper)
    a = Cipher.random_key()
    b = Cipher.random_key()
    Application.put_env(:secret_keeper, :repo, TestRepo)

    Application.put_env(
      :secret_keeper,
      :key_provider,
      {TestKeys, current: "a", keys: %{"a" => a, "b" => b}}
    )

    on_exit(fn ->
      Mix.shell(Mix.Shell.IO)

      for {k, _} <- Application.get_all_env(:secret_keeper),
          do: Application.delete_env(:secret_keeper, k)

      for {k, v} <- old, do: Application.put_env(:secret_keeper, k, v)
    end)

    :ok
  end

  defp run(args) do
    Mix.Task.reenable("secret_keeper.rewrap")
    Mix.Task.run("secret_keeper.rewrap", args)
  end

  defp output do
    receive do
      {:mix_shell, :info, [msg]} -> msg <> output()
    after
      0 -> ""
    end
  end

  test "rewraps and prints counts and key ids only" do
    {:ok, id} = SecretKeeper.put({"site", 1}, "smtp", "password", "topsecretvalue")
    run(["a", "b"])
    out = output()
    assert out == "rewrapped 1 secret(s) from a to b"
    refute out =~ "topsecretvalue"
    assert TestRepo.get!(Secret, id).key_id == "b"
    assert {:ok, v} = SecretKeeper.fetch(id)
    assert Value.reveal(v) == "topsecretvalue"
  end

  test "raises when :repo is not configured" do
    Application.delete_env(:secret_keeper, :repo)
    err = assert_raise Mix.Error, fn -> run(["a", "b"]) end
    assert err.message =~ "config :secret_keeper, :repo is not set"
  end

  test "bad usage and failures raise Mix.Error without key material" do
    assert_raise Mix.Error, fn -> run(["a"]) end
    assert_raise Mix.Error, fn -> run(["a", "BAD"]) end
    err = assert_raise Mix.Error, fn -> run(["a", "zz"]) end
    assert err.message =~ "key_unavailable"
  end
end
