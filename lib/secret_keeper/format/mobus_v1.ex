defmodule SecretKeeper.Format.MobusV1 do
  @moduledoc """
  Read-only reader for MOBuS vault v1 secrets (`MobusCore.Vault.Encryption`).

  Layout, as written by MOBuS `encrypt_payload/2`:

    * `encrypted_payload` — raw AES-256-GCM ciphertext of the payload under a per-secret DEK.
    * `metadata` — base64 `"iv"` (12 bytes), `"auth_tag"` (16 bytes), `"aad"`, plus
      `"payload_format"` (`"binary"` or `"json"`).
    * `wrapped_key` — the DEK, AES-256-GCM encrypted under the tenant master key (the
      `tenant_master` key part).
    * `key_part_metadata` — that key part's own base64 `"iv"`, `"auth_tag"` and `"aad"`.

  The stored AADs are used as stored: v1 does not bind a ciphertext to its row (see the
  comparison doc §1.1). This module only opens v1 data; it never writes it.

  Payload decoding follows MOBuS: `"json"` is JSON-decoded (a JSON object becomes a map);
  any other or missing `payload_format` returns the plaintext binary. A JSON payload that is
  not an object (MOBuS also accepts lists) is returned as its JSON text, because
  `SecretKeeper.Value` holds only binaries and maps.

  `user_passphrase` key parts are not supported.
  """
  alias SecretKeeper.{Cipher, Value}

  @type stored :: %{
          required(:encrypted_payload) => binary(),
          required(:metadata) => map(),
          required(:wrapped_key) => binary(),
          required(:key_part_metadata) => map()
        }

  @spec open(stored(), binary()) :: {:ok, Value.t()} | {:error, :decryption_failed}
  def open(
        %{
          encrypted_payload: ciphertext,
          metadata: metadata,
          wrapped_key: wrapped_key,
          key_part_metadata: kp_metadata
        },
        master_key
      )
      when is_binary(ciphertext) and is_map(metadata) and is_binary(wrapped_key) and
             is_map(kp_metadata) and is_binary(master_key) do
    with {:ok, dek} <- decrypt(master_key, wrapped_key, kp_metadata),
         {:ok, plain} <- decrypt(dek, ciphertext, metadata) do
      decode(plain, Map.get(metadata, "payload_format"))
    end
  end

  def open(_stored, _master_key), do: {:error, :decryption_failed}

  defp decrypt(key, ciphertext, metadata) do
    with {:ok, iv} <- b64(metadata, "iv"),
         {:ok, tag} <- b64(metadata, "auth_tag"),
         {:ok, aad} <- b64(metadata, "aad") do
      Cipher.decrypt(key, iv, ciphertext, tag, aad)
    end
  end

  defp b64(metadata, field) do
    with value when is_binary(value) <- Map.get(metadata, field),
         {:ok, bin} <- Base.decode64(value) do
      {:ok, bin}
    else
      _ -> {:error, :decryption_failed}
    end
  end

  defp decode(plain, "json") do
    case Jason.decode(plain) do
      {:ok, map} when is_map(map) -> {:ok, Value.wrap(map)}
      {:ok, _not_a_map} -> {:ok, Value.wrap(plain)}
      {:error, _} -> {:error, :decryption_failed}
    end
  end

  defp decode(plain, _binary_or_missing), do: {:ok, Value.wrap(plain)}
end
