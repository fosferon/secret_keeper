defmodule SecretKeeper.Ecto.EncryptedTest do
  use SecretKeeper.DataCase
  alias SecretKeeper.{Cipher, Value}
  alias SecretKeeper.Ecto.Encrypted

  @k1 Cipher.random_key()
  @k2 Cipher.random_key()
  @cfg {SecretKeeper.TestKeys, current: "k1", keys: %{"k1" => @k1, "k2" => @k2}}

  defmodule Doc do
    use Ecto.Schema

    @cfg {SecretKeeper.TestKeys,
          current: "k1", keys: %{"k1" => :binary.copy("a", 32), "k2" => :binary.copy("b", 32)}}

    schema "secret_keeper_inline_docs" do
      field(:token, SecretKeeper.Ecto.Encrypted, key_provider: @cfg, aad: "doc:token")

      field(:settings, SecretKeeper.Ecto.Encrypted,
        format: :json,
        key_provider: @cfg,
        aad: "doc:settings"
      )
    end
  end

  setup do
    TestRepo.query!(
      "CREATE TABLE secret_keeper_inline_docs (id bigserial primary key, token bytea, settings bytea)"
    )

    :ok
  end

  defp params(opts \\ []), do: Encrypted.init(Keyword.merge([key_provider: @cfg], opts))

  test "round trips binary and json through a real schema, redacted on inspect" do
    {:ok, d} =
      %Doc{token: Value.wrap("s3cret"), settings: Value.wrap(%{"a" => 1})}
      |> TestRepo.insert()

    raw = TestRepo.query!("SELECT token FROM secret_keeper_inline_docs").rows |> hd() |> hd()
    assert <<"ESv2", 2, "k1", _::binary>> = raw
    refute raw =~ "s3cret"

    loaded = TestRepo.get!(Doc, d.id)
    assert Value.reveal(loaded.token) == "s3cret"
    assert Value.reveal(loaded.settings) == %{"a" => 1}
    refute inspect(loaded) =~ "s3cret"
    assert inspect(loaded) =~ "redacted"
  end

  test "nil round trips" do
    assert {:ok, nil} = Encrypted.dump(nil, nil, params())
    assert {:ok, nil} = Encrypted.load(nil, nil, params())
  end

  test "cast" do
    assert {:ok, %Value{}} = Encrypted.cast("x", params())
    assert {:ok, %Value{}} = Encrypted.cast(%{"a" => 1}, params(format: :json))
    v = Value.wrap("x")
    assert {:ok, ^v} = Encrypted.cast(v, params())
    assert :error = Encrypted.cast(%{"a" => 1}, params())
    assert :error = Encrypted.cast("x", params(format: :json))
    assert :error = Encrypted.cast(%URI{}, params(format: :json))
    assert :error = Encrypted.cast(123, params())
  end

  test "cast of a Value respects the field format" do
    assert :error = Encrypted.cast(Value.wrap(%{"a" => 1}), params())
    assert :error = Encrypted.cast(Value.wrap("x"), params(format: :json))
    assert {:ok, _} = Encrypted.cast(Value.wrap(%{"a" => 1}), params(format: :json))
  end

  @redacted "SecretKeeper.Ecto.Encrypted: cannot dump value (redacted)"

  test "dump of an unencodable json map raises the fixed redacted message" do
    err =
      assert_raise ArgumentError, fn ->
        Encrypted.dump(Value.wrap(%{"a" => {"hunter2", 2}}), nil, params(format: :json))
      end

    assert err.message == @redacted
  end

  test "raw values written without cast are encrypted and load back" do
    {:ok, d} = TestRepo.insert(%Doc{token: "hunter2", settings: %{"a" => "hunter2"}})
    raw = TestRepo.query!("SELECT token, settings FROM secret_keeper_inline_docs").rows |> hd()
    for col <- raw, do: assert(<<"ESv2", 2, "k1", _::binary>> = col) && refute(col =~ "hunter2")
    loaded = TestRepo.get!(Doc, d.id)
    assert Value.reveal(loaded.token) == "hunter2"
    assert Value.reveal(loaded.settings) == %{"a" => "hunter2"}

    {:ok, _} = loaded |> Ecto.Changeset.change(token: "hunter3") |> TestRepo.update()
    [[tok]] = TestRepo.query!("SELECT token FROM secret_keeper_inline_docs").rows
    refute tok =~ "hunter3"
    assert Value.reveal(TestRepo.get!(Doc, d.id).token) == "hunter3"

    {1, _} = TestRepo.insert_all(Doc, [%{token: "hunter4", settings: %{"b" => 1}}])
    toks = TestRepo.all(Doc) |> Enum.map(&Value.reveal(&1.token)) |> Enum.sort()
    assert toks == ["hunter3", "hunter4"]

    refute inspect(TestRepo.query!("SELECT token FROM secret_keeper_inline_docs").rows) =~
             "hunter4"
  end

  test "a wrong-shape value raises without the value or the key provider opts" do
    key_text = :binary.copy("a", 32)

    for doc <- [%Doc{token: %{"hunter2" => 1}}, %Doc{settings: "hunter2"}, %Doc{token: 12_345}] do
      err = assert_raise ArgumentError, fn -> TestRepo.insert(doc) end
      assert err.message == @redacted
      msg = Exception.message(err)

      for n <- ["hunter2", "12345", key_text, Base.encode64(key_text), "keys", "TestKeys"],
          do: refute(msg =~ n)
    end
  end

  test "tampered blob, truncation and bad prefix load as :error" do
    {:ok, blob} = Encrypted.dump(Value.wrap("x"), nil, params())
    size = byte_size(blob)
    <<head::binary-size(size - 1), last>> = blob
    assert :error = Encrypted.load(<<head::binary, Bitwise.bxor(last, 1)>>, nil, params())
    assert :error = Encrypted.load(binary_part(blob, 0, 10), nil, params())
    assert :error = Encrypted.load("XXXX" <> binary_part(blob, 4, size - 4), nil, params())
    assert :error = Encrypted.load("", nil, params())
  end

  test "unknown key id and wrong aad load as :error" do
    {:ok, blob} = Encrypted.dump(Value.wrap("x"), nil, params())
    other = {SecretKeeper.TestKeys, current: "k2", keys: %{"k2" => @k2}}
    assert :error = Encrypted.load(blob, nil, params(key_provider: other))
    assert :error = Encrypted.load(blob, nil, params(aad: "different"))
    assert {:ok, %Value{}} = Encrypted.load(blob, nil, params())
  end

  test "json load failures are :error" do
    p = params(format: :json)
    {:ok, bin} = Encrypted.dump(Value.wrap("not json"), nil, params())
    assert :error = Encrypted.load(bin, nil, p)
    {:ok, list} = Encrypted.dump(Value.wrap("[1,2]"), nil, params())
    assert :error = Encrypted.load(list, nil, p)
  end

  test "dump with unavailable key or wrong value shape raises the redacted message" do
    missing = params(key_provider: {SecretKeeper.TestKeys, current: "zz", keys: %{}})
    err = assert_raise ArgumentError, fn -> Encrypted.dump(Value.wrap("x"), nil, missing) end
    assert err.message == @redacted

    for {v, p} <- [
          {Value.wrap(%{"a" => 1}), params()},
          {%{"a" => 1}, params()},
          {"raw", params(format: :json)},
          {%URI{}, params(format: :json)},
          {123, params()}
        ] do
      err = assert_raise ArgumentError, fn -> Encrypted.dump(v, nil, p) end
      assert err.message == @redacted
    end

    assert {:ok, <<"ESv2", _::binary>>} = Encrypted.dump("raw", nil, params())
    assert {:ok, <<"ESv2", _::binary>>} = Encrypted.dump(%{"a" => 1}, nil, params(format: :json))
  end

  test "blob under an old key still loads while it stays in the keyring" do
    old = {SecretKeeper.TestKeys, current: "k1", keys: %{"k1" => @k1, "k2" => @k2}}
    new = {SecretKeeper.TestKeys, current: "k2", keys: %{"k1" => @k1, "k2" => @k2}}
    {:ok, blob} = Encrypted.dump(Value.wrap("x"), nil, params(key_provider: old))
    assert {:ok, v} = Encrypted.load(blob, nil, params(key_provider: new))
    assert Value.reveal(v) == "x"
    {:ok, blob2} = Encrypted.dump(Value.wrap("x"), nil, params(key_provider: new))
    assert <<"ESv2", 2, "k2", _::binary>> = blob2
  end

  test "equal? compares revealed values" do
    assert Encrypted.equal?(Value.wrap("a"), Value.wrap("a"), params())
    refute Encrypted.equal?(Value.wrap("a"), Value.wrap("b"), params())
    assert Encrypted.equal?(nil, nil, params())
    refute Encrypted.equal?(nil, Value.wrap("a"), params())
  end
end
