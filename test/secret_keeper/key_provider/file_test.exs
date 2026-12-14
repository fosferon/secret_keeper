defmodule SecretKeeper.KeyProvider.FileTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog
  alias SecretKeeper.{KeyProvider, KeyringFile}

  @key32 :binary.copy(<<7>>, 32)

  setup do
    dir = Path.join(System.tmp_dir!(), "secret_keeper_kp_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)
    {:ok, dir: dir}
  end

  defp write(dir, name, body, mode \\ 0o600) do
    path = Path.join(dir, name)
    File.write!(path, body)
    File.chmod!(path, mode)
    path
  end

  defp valid_body(key \\ @key32),
    do:
      "# keyring\ncurrent k1\nkey k1 #{Base.encode64(key)}\nkey k0 #{Base.encode64(:binary.copy(<<1>>, 32))}\n"

  defp cfg(path), do: {KeyProvider.File, [path: path]}

  test "valid file answers current and fetch", %{dir: dir} do
    path = write(dir, "keys", valid_body())
    assert {:ok, "k1"} = KeyProvider.current(cfg(path))
    assert {:ok, @key32} = KeyProvider.fetch("k1", cfg(path))
    assert {:ok, <<1, _::binary>>} = KeyProvider.fetch("k0", cfg(path))
  end

  test "current_key answers id and key in one read", %{dir: dir} do
    path = write(dir, "keys", valid_body())
    assert {:ok, {"k1", @key32}} = KeyProvider.File.current_key(path: path)
    assert {:ok, {"k1", @key32}} = KeyProvider.current_key(cfg(path))
    File.chmod!(path, 0o644)
    capture_log(fn -> assert {:error, :key_unavailable} = KeyProvider.current_key(cfg(path)) end)
  end

  test "unknown key id is key_unavailable", %{dir: dir} do
    path = write(dir, "keys", valid_body())
    assert {:error, :key_unavailable} = KeyProvider.fetch("nope", cfg(path))
  end

  test "mode 0644 is refused, logged, never fixed", %{dir: dir} do
    path = write(dir, "keys", valid_body(), 0o644)

    log =
      capture_log(fn ->
        assert {:error, :key_unavailable} = KeyProvider.current(cfg(path))
        assert {:error, :key_unavailable} = KeyProvider.fetch("k1", cfg(path))
      end)

    assert log =~ "mode 0644"
    assert log =~ path
    refute log =~ Base.encode64(@key32)
    assert Bitwise.band(File.lstat!(path).mode, 0o777) == 0o644
  end

  test "symlink is refused", %{dir: dir} do
    real = write(dir, "real", valid_body())
    link = Path.join(dir, "link")
    File.ln_s!(real, link)

    log =
      capture_log(fn -> assert {:error, :key_unavailable} = KeyProvider.current(cfg(link)) end)

    assert log =~ "not_regular"
    assert {:error, {:not_regular, :symlink}} = KeyringFile.read(link)
  end

  test "31-byte key is refused", %{dir: dir} do
    body = "current k1\nkey k1 #{Base.encode64(:binary.copy(<<7>>, 31))}\n"
    path = write(dir, "keys", body)

    log =
      capture_log(fn ->
        assert {:error, :key_unavailable} = KeyProvider.fetch("k1", cfg(path))
      end)

    assert log =~ "invalid_key_length"
    assert {:error, {:invalid_key_length, "k1"}} = KeyringFile.read(path)
  end

  test "malformed keyrings", %{dir: dir} do
    k = Base.encode64(@key32)
    two = write(dir, "two", "current k1\ncurrent k2\nkey k1 #{k}\nkey k2 #{k}\n")
    absent = write(dir, "absent", "current zz\nkey k1 #{k}\n")
    none = write(dir, "none", "key k1 #{k}\n")
    badid = write(dir, "badid", "current K1\nkey K1 #{k}\n")
    for p <- [two, absent, none, badid], do: assert({:error, :malformed} = KeyringFile.read(p))
    capture_log(fn -> assert {:error, :key_unavailable} = KeyProvider.current(cfg(two)) end)
  end

  test "missing file", %{dir: dir} do
    path = Path.join(dir, "nope")
    assert {:error, :missing} = KeyringFile.read(path)
    capture_log(fn -> assert {:error, :key_unavailable} = KeyProvider.current(cfg(path)) end)
  end

  test "env provider parses keyring text from the variable" do
    var = "SECRET_KEEPER_TEST_KEYS_#{System.unique_integer([:positive])}"
    System.put_env(var, "current e1\nkey e1 #{Base.encode64(@key32)}\n")
    on_exit(fn -> System.delete_env(var) end)
    cfg = {KeyProvider.Env, [var: var]}
    assert {:ok, "e1"} = KeyProvider.current(cfg)
    assert {:ok, @key32} = KeyProvider.fetch("e1", cfg)
    assert {:error, :key_unavailable} = KeyProvider.fetch("x", cfg)

    capture_log(fn ->
      assert {:error, :key_unavailable} =
               KeyProvider.current({KeyProvider.Env, [var: var <> "_UNSET"]})
    end)
  end

  test "key id length bounds", %{dir: dir} do
    k = Base.encode64(@key32)
    ok = String.duplicate("a", 32)
    bad = String.duplicate("a", 33)
    p1 = write(dir, "ok", "current #{ok}\nkey #{ok} #{k}\n")
    p2 = write(dir, "bad", "current #{bad}\nkey #{bad} #{k}\n")
    assert {:ok, %{current: ^ok}} = KeyringFile.read(p1)
    assert {:error, :malformed} = KeyringFile.read(p2)
  end

  test "duplicate key id is malformed", %{dir: dir} do
    k = Base.encode64(@key32)
    p = write(dir, "dup", "current k1\nkey k1 #{k}\nkey k1 #{k}\n")
    assert {:error, :malformed} = KeyringFile.read(p)
  end

  test "a directory as key path is refused", %{dir: dir} do
    capture_log(fn -> assert {:error, :key_unavailable} = KeyProvider.current(cfg(dir)) end)
    assert {:error, {:not_regular, :directory}} = KeyringFile.read(dir)
  end
end
