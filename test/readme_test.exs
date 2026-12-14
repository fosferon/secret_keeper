defmodule SecretKeeper.ReadmeTest do
  # Runs the README's Use, JSON, release-keyring and Rotate snippets against a File-provider keyring made
  # by the documented mix task. The Install, Configure, Migration, SQL and Ecto-type snippets
  # are covered by migration_test, key_provider/file_test and ecto/encrypted_test.
  use SecretKeeper.DataCase, async: false

  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    path = Path.join(dir, "secrets.keyring")

    ExUnit.CaptureIO.capture_io(fn ->
      Mix.Tasks.SecretKeeper.Gen.Key.run([path, "--id", "k1a2b3c4d"])
    end)

    old = Application.get_all_env(:secret_keeper)
    Application.put_env(:secret_keeper, :repo, SecretKeeper.TestRepo)

    Application.put_env(
      :secret_keeper,
      :key_provider,
      {SecretKeeper.KeyProvider.File, path: path}
    )

    on_exit(fn ->
      for {k, _} <- Application.get_all_env(:secret_keeper),
          do: Application.delete_env(:secret_keeper, k)

      for {k, v} <- old, do: Application.put_env(:secret_keeper, k, v)
    end)

    {:ok, path: path}
  end

  test "Use snippet" do
    {:ok, id} = SecretKeeper.put({"site", 3}, "smtp", "password", "hunter2")

    {:ok, api_id} =
      SecretKeeper.put({"site", 3}, "api", "token", %{"key" => "abc"},
        metadata: %{"label" => "main"}
      )

    assert is_binary(api_id)

    {:error, :conflict} = SecretKeeper.put({"site", 3}, "smtp", "password", "other")

    {:ok, value} = SecretKeeper.fetch(id)
    assert inspect(value) == "#SecretKeeper.Value<redacted>"
    "hunter2" = SecretKeeper.Value.reveal(value)

    {:ok, ^id} = SecretKeeper.update(id, "correct horse")

    {:ok, %{owner_type: "site", name: "smtp", use_count: 1, key_available: true}} =
      SecretKeeper.describe(id)

    {:ok, ^id} = SecretKeeper.lookup({"site", 3}, "smtp")

    :ok = SecretKeeper.key_status()

    {:ok, orphans} = SecretKeeper.orphans("site", [1, 2])
    assert length(orphans) == 2

    :ok = SecretKeeper.delete(id)
    assert {:error, :not_found} = SecretKeeper.fetch(id)
  end

  test "JSON round trip snippet" do
    {:ok, id} =
      SecretKeeper.put({"site", 3}, "imap", "login", %{user: "a", since: ~D[2026-01-01]})

    {:ok, v} = SecretKeeper.fetch(id)
    %{"user" => "a", "since" => "2026-01-01"} = SecretKeeper.Value.reveal(v)
  end

  test "release KeyringFile snippets", %{tmp_dir: dir} do
    path = Path.join(dir, "release.keyring")

    id = "k2026a"

    :ok =
      SecretKeeper.KeyringFile.write(path, %{
        current: id,
        keys: %{id => SecretKeeper.Cipher.random_key()}
      })

    id = "2027a"
    {:ok, ring} = SecretKeeper.KeyringFile.read(path)
    false = Map.has_key?(ring.keys, id)

    :ok =
      SecretKeeper.KeyringFile.write(path, %{
        current: id,
        keys: Map.put(ring.keys, id, SecretKeeper.Cipher.random_key())
      })

    assert {:ok, %{current: "2027a", keys: keys}} = SecretKeeper.KeyringFile.read(path)
    assert Map.keys(keys) |> Enum.sort() == ["2027a", "k2026a"]
    assert Bitwise.band(File.lstat!(path).mode, 0o777) == 0o600
  end

  test "Rotate snippet", %{path: path} do
    {:ok, id} = SecretKeeper.put({"site", 3}, "smtp", "password", "hunter2")

    ExUnit.CaptureIO.capture_io(fn ->
      Mix.Tasks.SecretKeeper.Gen.Key.run([path, "--id", "2027a", "--make-current"])
    end)

    assert {:ok, 1} = SecretKeeper.rewrap("k1a2b3c4d", "2027a")
    {:ok, value} = SecretKeeper.fetch(id)
    assert SecretKeeper.Value.reveal(value) == "hunter2"

    assert %{rows: [[0]]} =
             SecretKeeper.TestRepo.query!(
               "SELECT count(*) FROM secret_keeper WHERE key_id = 'k1a2b3c4d'"
             )
  end
end
