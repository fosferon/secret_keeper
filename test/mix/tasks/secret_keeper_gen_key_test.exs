defmodule Mix.Tasks.SecretKeeper.GenKeyTest do
  use ExUnit.Case, async: false
  alias SecretKeeper.KeyringFile

  setup do
    dir = Path.join(System.tmp_dir!(), "secret_keeper_gk_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)
    Mix.shell(Mix.Shell.Process)
    on_exit(fn -> Mix.shell(Mix.Shell.IO) end)
    {:ok, path: Path.join(dir, "keyring")}
  end

  defp run(args) do
    Mix.Task.reenable("secret_keeper.gen.key")
    Mix.Task.run("secret_keeper.gen.key", args)
  end

  defp output do
    receive do
      {:mix_shell, :info, [msg]} -> msg <> output()
    after
      0 -> ""
    end
  end

  test "creates 0600 file that parses, then appends, then switches current", %{path: path} do
    run([path, "--id", "a1"])
    out1 = output()
    assert out1 =~ "a1"
    assert Bitwise.band(File.lstat!(path).mode, 0o777) == 0o600
    assert {:ok, %{current: "a1", keys: %{"a1" => k1}}} = KeyringFile.read(path)

    run([path, "--id", "b2"])
    out2 = output()
    assert {:ok, %{current: "a1", keys: %{"a1" => ^k1, "b2" => k2}}} = KeyringFile.read(path)

    run([path, "--id", "c3", "--make-current"])
    out3 = output()

    assert {:ok, %{current: "c3", keys: %{"a1" => ^k1, "b2" => ^k2, "c3" => k3}}} =
             KeyringFile.read(path)

    assert Bitwise.band(File.lstat!(path).mode, 0o777) == 0o600

    for k <- [k1, k2, k3], o <- [out1, out2, out3], do: refute(o =~ Base.encode64(k))
  end

  test "error messages carry no key material", %{path: path} do
    run([path, "--id", "a1"])
    {:ok, %{keys: keys}} = KeyringFile.read(path)
    err = assert_raise Mix.Error, fn -> run([path, "--id", "a1"]) end
    for {_, k} <- keys, do: refute(err.message =~ Base.encode64(k))
  end

  test "existing lock file refuses and leaves keyring unchanged", %{path: path} do
    run([path, "--id", "a1"])
    before = File.read!(path)
    File.write!(path <> ".lock", "")
    err = assert_raise Mix.Error, fn -> run([path, "--id", "b2"]) end
    assert err.message =~ "another secret_keeper.gen.key run holds #{path}.lock"
    assert err.message =~ "rm #{path}.lock"
    assert err.message =~ "no secret_keeper.gen.key run is active"
    assert File.read!(path) == before
    assert File.exists?(path <> ".lock")
  end

  test "lock is removed after a successful run and after a refusal", %{path: path} do
    run([path, "--id", "a1"])
    refute File.exists?(path <> ".lock")
    assert_raise Mix.Error, fn -> run([path, "--id", "a1"]) end
    refute File.exists?(path <> ".lock")
  end

  test "refuses an existing keyring with mode 0644 and does not change it", %{path: path} do
    run([path, "--id", "a1"])
    File.chmod!(path, 0o644)
    before = File.read!(path)
    assert_raise Mix.Error, fn -> run([path, "--id", "b2"]) end
    assert File.read!(path) == before
    assert Bitwise.band(File.lstat!(path).mode, 0o777) == 0o644
  end

  test "creates missing keyring directories with mode 0700", %{path: path} do
    base = Path.join(Path.dirname(path), "etc")
    nested = Path.join([base, "myapp", "keyring"])
    run([nested, "--id", "a1"])
    assert {:ok, %{current: "a1"}} = KeyringFile.read(nested)
    assert Bitwise.band(File.lstat!(Path.dirname(nested)).mode, 0o777) == 0o700
    assert Bitwise.band(File.lstat!(base).mode, 0o777) == 0o700
  end

  test "leaves an existing directory's mode alone", %{path: path} do
    dir = Path.dirname(path)
    File.chmod!(dir, 0o755)
    run([path, "--id", "a1"])
    assert Bitwise.band(File.lstat!(dir).mode, 0o777) == 0o755
  end

  test "reusing an id fails", %{path: path} do
    run([path, "--id", "a1"])
    assert_raise Mix.Error, fn -> run([path, "--id", "a1"]) end
    assert {:ok, %{keys: keys}} = KeyringFile.read(path)
    assert map_size(keys) == 1
  end

  test "generates an id when none given", %{path: path} do
    run([path])
    assert {:ok, %{current: id}} = KeyringFile.read(path)
    assert output() =~ id
  end
end
