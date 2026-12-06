defmodule ExSecrets.ReadmeTest do
  # Runs the README's Use, JSON, release-keyring and Rotate snippets against a File-provider keyring made
  # by the documented mix task. The Install, Configure, Migration, SQL and Ecto-type snippets
  # are covered by migration_test, key_provider/file_test and ecto/encrypted_test.
  use ExSecrets.DataCase, async: false

  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    path = Path.join(dir, "secrets.keyring")

    ExUnit.CaptureIO.capture_io(fn ->
      Mix.Tasks.ExSecrets.Gen.Key.run([path, "--id", "k1a2b3c4d"])
    end)

    old = Application.get_all_env(:ex_secrets)
    Application.put_env(:ex_secrets, :repo, ExSecrets.TestRepo)
    Application.put_env(:ex_secrets, :key_provider, {ExSecrets.KeyProvider.File, path: path})

    on_exit(fn ->
      for {k, _} <- Application.get_all_env(:ex_secrets),
          do: Application.delete_env(:ex_secrets, k)

      for {k, v} <- old, do: Application.put_env(:ex_secrets, k, v)
    end)

    {:ok, path: path}
  end

  test "Use snippet" do
    {:ok, id} = ExSecrets.put({"site", 3}, "smtp", "password", "hunter2")

    {:ok, api_id} =
      ExSecrets.put({"site", 3}, "api", "token", %{"key" => "abc"},
        metadata: %{"label" => "main"}
      )

    assert is_binary(api_id)

    {:error, :conflict} = ExSecrets.put({"site", 3}, "smtp", "password", "other")

    {:ok, value} = ExSecrets.fetch(id)
    assert inspect(value) == "#ExSecrets.Value<redacted>"
    "hunter2" = ExSecrets.Value.reveal(value)

    {:ok, ^id} = ExSecrets.update(id, "correct horse")

    {:ok, %{owner_type: "site", name: "smtp", use_count: 1, key_available: true}} =
      ExSecrets.describe(id)

    {:ok, ^id} = ExSecrets.lookup({"site", 3}, "smtp")

    :ok = ExSecrets.key_status()

    {:ok, orphans} = ExSecrets.orphans("site", [1, 2])
    assert length(orphans) == 2

    :ok = ExSecrets.delete(id)
    assert {:error, :not_found} = ExSecrets.fetch(id)
  end

  test "JSON round trip snippet" do
    {:ok, id} = ExSecrets.put({"site", 3}, "imap", "login", %{user: "a", since: ~D[2026-01-01]})
    {:ok, v} = ExSecrets.fetch(id)
    %{"user" => "a", "since" => "2026-01-01"} = ExSecrets.Value.reveal(v)
  end

  test "release KeyringFile snippets", %{tmp_dir: dir} do
    path = Path.join(dir, "release.keyring")

    id = "k2026a"

    :ok =
      ExSecrets.KeyringFile.write(path, %{
        current: id,
        keys: %{id => ExSecrets.Cipher.random_key()}
      })

    id = "2027a"
    {:ok, ring} = ExSecrets.KeyringFile.read(path)
    false = Map.has_key?(ring.keys, id)

    :ok =
      ExSecrets.KeyringFile.write(path, %{
        current: id,
        keys: Map.put(ring.keys, id, ExSecrets.Cipher.random_key())
      })

    assert {:ok, %{current: "2027a", keys: keys}} = ExSecrets.KeyringFile.read(path)
    assert Map.keys(keys) |> Enum.sort() == ["2027a", "k2026a"]
    assert Bitwise.band(File.lstat!(path).mode, 0o777) == 0o600
  end

  test "Rotate snippet", %{path: path} do
    {:ok, id} = ExSecrets.put({"site", 3}, "smtp", "password", "hunter2")

    ExUnit.CaptureIO.capture_io(fn ->
      Mix.Tasks.ExSecrets.Gen.Key.run([path, "--id", "2027a", "--make-current"])
    end)

    assert {:ok, 1} = ExSecrets.rewrap("k1a2b3c4d", "2027a")
    {:ok, value} = ExSecrets.fetch(id)
    assert ExSecrets.Value.reveal(value) == "hunter2"

    assert %{rows: [[0]]} =
             ExSecrets.TestRepo.query!(
               "SELECT count(*) FROM ex_secrets WHERE key_id = 'k1a2b3c4d'"
             )
  end
end
