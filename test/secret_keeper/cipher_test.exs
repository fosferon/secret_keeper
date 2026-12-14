defmodule SecretKeeper.CipherTest do
  use ExUnit.Case, async: true
  alias SecretKeeper.Cipher

  defp flip(<<b, rest::binary>>), do: <<Bitwise.bxor(b, 1), rest::binary>>

  test "round trip and tamper" do
    k = Cipher.random_key()
    {iv, ct, tag} = Cipher.encrypt(k, "payload", "aad")
    assert byte_size(iv) == 12 and byte_size(tag) == 16
    assert {:ok, "payload"} = Cipher.decrypt(k, iv, ct, tag, "aad")

    for {i, c, t, a, kk} <- [
          {iv, ct, tag, "other", k},
          {iv, flip(ct), tag, "aad", k},
          {iv, ct, flip(tag), "aad", k},
          {flip(iv), ct, tag, "aad", k},
          {iv, ct, tag, "aad", Cipher.random_key()}
        ],
        do: assert({:error, :decryption_failed} = Cipher.decrypt(kk, i, c, t, a))
  end

  test "two encryptions of the same input differ" do
    k = Cipher.random_key()
    {iv1, ct1, _} = Cipher.encrypt(k, "same", "aad")
    {iv2, ct2, _} = Cipher.encrypt(k, "same", "aad")
    assert iv1 != iv2
    assert ct1 != ct2
  end

  test "random_key is 32 bytes" do
    assert byte_size(Cipher.random_key()) == 32
  end

  test "wrong-size key returns an error instead of raising" do
    k = Cipher.random_key()
    {iv, ct, tag} = Cipher.encrypt(k, "p", "a")
    short = binary_part(k, 0, 31)
    assert {:error, :decryption_failed} = Cipher.decrypt(short, iv, ct, tag, "a")
    assert {:error, :decryption_failed} = Cipher.decrypt(k, "short", ct, tag, "a")
    assert {:error, :decryption_failed} = Cipher.decrypt(:nope, iv, ct, tag, "a")
  end

  test "empty plaintext round trips" do
    k = Cipher.random_key()
    {iv, ct, tag} = Cipher.encrypt(k, "", "a")
    assert {:ok, ""} = Cipher.decrypt(k, iv, ct, tag, "a")
  end
end
