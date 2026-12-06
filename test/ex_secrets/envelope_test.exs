defmodule ExSecrets.EnvelopeTest do
  use ExUnit.Case, async: true

  alias ExSecrets.{Envelope, Secret, TestKeys, Value}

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
end
