defmodule SecretKeeper.Cipher do
  @moduledoc """
  AES-256-GCM primitives: 32-byte keys, 12-byte random IV, 16-byte tag.
  """

  @iv_bytes 12
  @tag_bytes 16
  @key_bytes 32

  @spec random_key() :: <<_::256>>
  def random_key, do: :crypto.strong_rand_bytes(@key_bytes)

  @spec encrypt(<<_::256>>, binary(), binary()) :: {binary(), binary(), binary()}
  def encrypt(key, plaintext, aad)
      when byte_size(key) == @key_bytes and is_binary(plaintext) and is_binary(aad) do
    iv = :crypto.strong_rand_bytes(@iv_bytes)

    {ciphertext, tag} =
      :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, plaintext, aad, @tag_bytes, true)

    {iv, ciphertext, tag}
  end

  def encrypt(_key, _plaintext, _aad),
    do: raise(ArgumentError, "SecretKeeper.Cipher.encrypt/3 requires a 32-byte key and binaries")

  @spec decrypt(binary(), binary(), binary(), binary(), binary()) ::
          {:ok, binary()} | {:error, :decryption_failed}
  def decrypt(key, iv, ciphertext, tag, aad)
      when is_binary(key) and byte_size(key) == @key_bytes and is_binary(iv) and
             byte_size(iv) == @iv_bytes and is_binary(ciphertext) and is_binary(tag) and
             byte_size(tag) == @tag_bytes and is_binary(aad) do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, aad, tag, false) do
      plaintext when is_binary(plaintext) -> {:ok, plaintext}
      _ -> {:error, :decryption_failed}
    end
  end

  def decrypt(_key, _iv, _ciphertext, _tag, _aad), do: {:error, :decryption_failed}
end
