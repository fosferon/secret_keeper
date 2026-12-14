defmodule SecretKeeper.EnvelopeTest do
  use ExUnit.Case, async: true

  alias SecretKeeper.{Envelope, Secret, TestKeys, Value}

  defp base(attrs \\ []) do
    struct!(
      %Secret{
        id: Ecto.UUID.generate(),
        owner_type: "site",
        owner_id: "42",
        name: "smtp",
        secret_type: "password"
      },
      attrs
    )
  end

  defp seal!(s, v, cfg) do
    {:ok, sealed} = Envelope.seal(s, Value.wrap(v), cfg)
    sealed
  end

  test "round trips a binary and a map" do
    cfg = TestKeys.config()
    assert {:ok, v} = Envelope.open(seal!(base(), "hunter2", cfg), cfg)
    assert Value.reveal(v) == "hunter2"

    sealed = seal!(base(), %{"user" => "a", "pass" => "b"}, cfg)
    assert sealed.payload_format == "json"
    assert {:ok, v} = Envelope.open(sealed, cfg)
    assert Value.reveal(v) == %{"user" => "a", "pass" => "b"}
  end

  test "rejects values that are not binary or map" do
    assert {:error, :invalid} = Envelope.seal(base(), %Value{value: 5}, TestKeys.config())
  end

  test "open refuses a row whose format is not v2" do
    cfg = TestKeys.config()
    sealed = seal!(base(), "hunter2", cfg)
    assert {:ok, _} = Envelope.open(sealed, cfg)

    for f <- ["v1", "mobus_v1", nil, "V2"],
        do: assert({:error, :decryption_failed} = Envelope.open(%{sealed | format: f}, cfg))
  end

  test "unencodable maps are :invalid, never a raise" do
    cfg = TestKeys.config()
    assert {:error, :invalid} = Envelope.seal(base(), Value.wrap(%{{"hunter2"} => 1}), cfg)
    assert {:error, :invalid} = Envelope.seal(base(), Value.wrap(%{"k" => {"hunter2"}}), cfg)
  end

  test "editing identity fields breaks decryption" do
    cfg = TestKeys.config()
    sealed = seal!(base(), "v", cfg)

    for change <- [
          [owner_type: "other"],
          [owner_id: "43"],
          [id: Ecto.UUID.generate()],
          [secret_type: "token"]
        ] do
      assert {:error, :decryption_failed} = Envelope.open(struct(sealed, change), cfg)
    end
  end

  test "swapping ciphertext/iv/tag between secrets fails" do
    cfg = TestKeys.config()
    a = seal!(base(), "a", cfg)
    b = seal!(base(id: Ecto.UUID.generate(), name: "other"), "b", cfg)
    swapped = %{a | ciphertext: b.ciphertext, iv: b.iv, tag: b.tag}
    assert {:error, :decryption_failed} = Envelope.open(swapped, cfg)
  end

  test "key_id: another valid key fails, unknown key is unavailable" do
    cfg = TestKeys.config()
    sealed = seal!(base(), "v", cfg)
    assert {:error, :decryption_failed} = Envelope.open(%{sealed | key_id: "k2"}, cfg)
    assert {:error, :key_unavailable} = Envelope.open(%{sealed | key_id: "nope"}, cfg)
  end

  test "re-sealing gives a different wrapped_dek and ciphertext" do
    cfg = TestKeys.config()
    a = seal!(base(), "same", cfg)
    b = seal!(base(id: a.id), "same", cfg)
    refute a.wrapped_dek == b.wrapped_dek
    refute a.ciphertext == b.ciphertext
  end

  test "rewrap keeps payload bytes, changes key, survives old key removal" do
    {mod, opts} = cfg = TestKeys.config(["k1", "k2"], "k1")
    sealed = seal!(base(), "v", cfg)
    assert {:ok, re} = Envelope.rewrap(sealed, "k2", cfg)
    assert {re.ciphertext, re.iv, re.tag} == {sealed.ciphertext, sealed.iv, sealed.tag}
    assert re.key_id == "k2"
    refute re.wrapped_dek == sealed.wrapped_dek

    only_k2 = {mod, current: "k2", keys: Map.take(opts[:keys], ["k2"])}
    assert {:ok, v} = Envelope.open(re, only_k2)
    assert Value.reveal(v) == "v"
  end

  test "rewrap to an unknown key is unavailable" do
    cfg = TestKeys.config()
    assert {:error, :key_unavailable} = Envelope.rewrap(seal!(base(), "v", cfg), "zz", cfg)
  end

  test "inspect of a sealed secret shows no key or plaintext material" do
    cfg = TestKeys.config()
    out = inspect(seal!(base(), "topsecretplaintext", cfg))
    refute out =~ "topsecretplaintext"
    refute out =~ "wrapped_dek"
    refute out =~ "ciphertext"
  end

  describe "hardening" do
    import ExUnit.CaptureLog

    test "uppercase UUID is canonicalised, stored and opens" do
      cfg = TestKeys.config()
      id = Ecto.UUID.generate()
      {:ok, sealed} = Envelope.seal(base(id: String.upcase(id)), Value.wrap("v"), cfg)
      assert sealed.id == id
      assert {:ok, _} = Envelope.open(sealed, cfg)
      assert {:error, :invalid} = Envelope.seal(base(id: "not-a-uuid"), Value.wrap("v"), cfg)
    end

    test "wrong-length key from a provider is key_unavailable and never logged" do
      cfg = {TestKeys.Short, []}
      key = TestKeys.Short.key()

      log =
        capture_log(fn ->
          assert {:error, :key_unavailable} = Envelope.seal(base(), Value.wrap("v"), cfg)
          sealed = seal!(base(), "v", TestKeys.config())
          assert {:error, :key_unavailable} = Envelope.open(%{sealed | key_id: "short"}, cfg)
          assert {:error, :key_unavailable} = Envelope.rewrap(sealed, "short", cfg)
        end)

      assert log =~ "invalid key length"
      assert log =~ "TestKeys.Short"
      refute log =~ key
      refute log =~ Base.encode64(key)
    end

    test "Cipher.encrypt with a bad key raises without leaking it" do
      key = "sixteen-byte-key"
      e = assert_raise ArgumentError, fn -> SecretKeeper.Cipher.encrypt(key, "x", "aad") end
      refute e.message =~ key
    end

    test "structs are rejected" do
      assert_raise ArgumentError, fn -> Value.wrap(%URI{}) end
      assert {:error, :invalid} = Envelope.seal(base(), %Value{value: %URI{}}, TestKeys.config())
    end

    test "known-answer AADs" do
      {_, opts} = cfg = TestKeys.config(["k1"], "k1")
      id = "0b0c2f2a-5a1e-4c63-9d3a-2f1d8a7a1111"
      s = base(id: id, owner_type: "site", owner_id: "42", secret_type: "password")
      sealed = seal!(s, "v", cfg)
      kek = opts[:keys]["k1"]

      wrap_aad = "exsecrets:v2:wrap:" <> id <> ":k1"
      pay_aad = "exsecrets:v2:site:42:" <> id <> ":password"

      dek =
        :crypto.crypto_one_time_aead(
          :aes_256_gcm,
          kek,
          sealed.dek_iv,
          sealed.wrapped_dek,
          wrap_aad,
          sealed.dek_tag,
          false
        )

      assert is_binary(dek)

      assert "v" ==
               :crypto.crypto_one_time_aead(
                 :aes_256_gcm,
                 dek,
                 sealed.iv,
                 sealed.ciphertext,
                 pay_aad,
                 sealed.tag,
                 false
               )
    end

    test "payload AAD id alone fails open even with a valid wrap for the forged id" do
      {_, opts} = cfg = TestKeys.config(["k1"], "k1")
      sealed = seal!(base(), "v", cfg)
      kek = opts[:keys]["k1"]
      forged = Ecto.UUID.generate()

      {:ok, dek} =
        SecretKeeper.Cipher.decrypt(
          kek,
          sealed.dek_iv,
          sealed.wrapped_dek,
          sealed.dek_tag,
          "exsecrets:v2:wrap:" <> sealed.id <> ":k1"
        )

      {iv, w, t} = SecretKeeper.Cipher.encrypt(kek, dek, "exsecrets:v2:wrap:" <> forged <> ":k1")
      forged_s = %{sealed | id: forged, wrapped_dek: w, dek_iv: iv, dek_tag: t}
      assert {:error, :decryption_failed} = Envelope.open(forged_s, cfg)
    end

    test "empty identity is rejected" do
      cfg = TestKeys.config()

      for f <- [:owner_type, :owner_id, :secret_type] do
        assert {:error, :invalid} = Envelope.seal(base([{f, ""}]), Value.wrap("v"), cfg)
      end
    end

    test "rewrap with bad arguments is invalid" do
      assert {:error, :invalid} = Envelope.rewrap(%Secret{}, nil, nil)
      assert {:error, :invalid} = Envelope.rewrap(:nope, "k1", nil)
    end
  end
end
