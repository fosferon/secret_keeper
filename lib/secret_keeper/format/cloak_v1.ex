defmodule SecretKeeper.Format.CloakV1 do
  @moduledoc """
  Read-only reader for Cloak 1.1.x ciphertexts (as written by a `Cloak.Vault` with the default AES-GCM cipher).

  A blob is `<<1, len, tag::binary-size(len), rest::binary>>`; `tag` selects the key from
  the keys map (`%{"AES.GCM.V1" => {:aes_gcm, key}, ...}`). Then, per cipher:

    * `:aes_gcm` — `rest = <<iv::16 bytes, gcm_tag::16 bytes, ciphertext>>`, AES-256-GCM with
      the fixed AAD `"AES256GCM"` (`Cloak.Ciphers.AES.GCM`).
    * `:aes_ctr` — `rest = <<iv::16 bytes, ciphertext>>`, AES-256-CTR (`Cloak.Ciphers.AES.CTR`).
      CTR is unauthenticated: a tampered CTR blob decrypts to
      garbage rather than failing. Use it only to migrate legacy data.

  Tags of 128 bytes or more (Cloak's long-length encoding) are not supported. Returns the
  plaintext binary; values written by a Cloak `Encrypted.Map` field come back as their JSON text.
  """

  @gcm_aad "AES256GCM"

  @type keys :: %{optional(binary()) => {:aes_gcm | :aes_ctr, binary()}}

  @spec open(binary(), keys()) :: {:ok, binary()} | {:error, :decryption_failed}
  def open(<<1, len, tag::binary-size(len), rest::binary>>, keys)
      when len < 128 and is_map(keys) do
    case Map.get(keys, tag) do
      {cipher, key} when is_binary(key) and byte_size(key) == 32 -> decrypt(cipher, key, rest)
      _ -> {:error, :decryption_failed}
    end
  end

  def open(_blob, _keys), do: {:error, :decryption_failed}

  defp decrypt(:aes_gcm, key, <<iv::binary-16, tag::binary-16, ciphertext::binary>>) do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, @gcm_aad, tag, false) do
      plain when is_binary(plain) -> {:ok, plain}
      _ -> {:error, :decryption_failed}
    end
  end

  defp decrypt(:aes_ctr, key, <<iv::binary-16, ciphertext::binary>>) do
    {:ok, :crypto.crypto_one_time(:aes_256_ctr, key, iv, ciphertext, false)}
  end

  defp decrypt(_cipher, _key, _rest), do: {:error, :decryption_failed}
end
