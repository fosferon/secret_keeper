defmodule SecretKeeper.Envelope do
  @moduledoc """
  v2 envelope: a per-secret DEK encrypts the payload, a master key (KEK) named by `key_id`
  wraps the DEK. Both AADs are recomputed from the row on every operation and never stored.

  Maps are JSON-encoded, so they round-trip with string keys.

  Threat-model note: `name` and `payload_format` are not authenticated. An attacker with SQL
  write access can swap the names of two secrets of the same owner (a lookup by name then
  returns the other secret), and flipping `payload_format` can make `open` fail or return the
  JSON text undecoded.
  """
  alias SecretKeeper.{Cipher, KeyProvider, Secret, Value}

  @type config :: KeyProvider.config() | nil

  @spec seal(Secret.t(), Value.t(), config) ::
          {:ok, Secret.t()} | {:error, :key_unavailable | :invalid}
  def seal(%Secret{id: id} = s, %Value{} = value, config) when is_binary(id) do
    with {:ok, id} <- canonical_id(id),
         s = %{s | id: id},
         {:ok, payload, format} <- encode(Value.reveal(value)),
         {:ok, {key_id, kek}} <- KeyProvider.current_key(config),
         true <- valid_identity?(s) or {:error, :invalid} do
      dek = Cipher.random_key()
      {dek_iv, wrapped, dek_tag} = Cipher.encrypt(kek, dek, wrap_aad(id, key_id))
      {iv, ct, tag} = Cipher.encrypt(dek, payload, payload_aad(s))

      {:ok,
       %{
         s
         | key_id: key_id,
           wrapped_dek: wrapped,
           dek_iv: dek_iv,
           dek_tag: dek_tag,
           ciphertext: ct,
           iv: iv,
           tag: tag,
           payload_format: format,
           format: "v2"
       }}
    end
  end

  def seal(_, _, _), do: {:error, :invalid}

  @spec open(Secret.t(), config) ::
          {:ok, Value.t()} | {:error, :decryption_failed | :key_unavailable}
  def open(%Secret{format: "v2"} = s, config) do
    with {:ok, dek} <- unwrap(s, config),
         {:ok, plain} <- Cipher.decrypt(dek, s.iv, s.ciphertext, s.tag, payload_aad(s)),
         {:ok, term} <- decode(plain, s.payload_format) do
      {:ok, Value.wrap(term)}
    end
  end

  # Any other format (a legacy row, a tampered column) is refused explicitly rather than
  # being decrypted under v2 rules.
  def open(%Secret{}, _config), do: {:error, :decryption_failed}

  @spec rewrap(Secret.t(), String.t(), config) ::
          {:ok, Secret.t()} | {:error, :decryption_failed | :key_unavailable}
  def rewrap(%Secret{id: id} = s, to_key_id, config)
      when is_binary(to_key_id) and is_binary(id) do
    with {:ok, dek} <- unwrap(s, config),
         {:ok, kek} <- KeyProvider.fetch(to_key_id, config) do
      {dek_iv, wrapped, dek_tag} = Cipher.encrypt(kek, dek, wrap_aad(id, to_key_id))
      {:ok, %{s | key_id: to_key_id, wrapped_dek: wrapped, dek_iv: dek_iv, dek_tag: dek_tag}}
    end
  end

  def rewrap(_, _, _), do: {:error, :invalid}

  defp canonical_id(id) do
    case Ecto.UUID.cast(id) do
      {:ok, id} -> {:ok, id}
      :error -> {:error, :invalid}
    end
  end

  defp unwrap(%Secret{id: id, key_id: key_id} = s, config) when is_binary(key_id) do
    with {:ok, kek} <- KeyProvider.fetch(key_id, config) do
      Cipher.decrypt(kek, s.dek_iv, s.wrapped_dek, s.dek_tag, wrap_aad(id, key_id))
    end
  end

  defp unwrap(_, _), do: {:error, :key_unavailable}

  # The "exsecrets:" prefix predates the rename to SecretKeeper. It is bound into every
  # ciphertext, so it must never change.
  defp payload_aad(%Secret{} = s) do
    "exsecrets:v2:" <>
      to_string(s.owner_type) <>
      ":" <> to_string(s.owner_id) <> ":" <> to_string(s.id) <> ":" <> to_string(s.secret_type)
  end

  defp wrap_aad(id, key_id), do: "exsecrets:v2:wrap:" <> to_string(id) <> ":" <> key_id

  defp valid_identity?(%Secret{owner_type: t, owner_id: o, secret_type: st}),
    do: Enum.all?([t, o, st], &(is_binary(&1) and &1 != ""))

  defp encode(bin) when is_binary(bin), do: {:ok, bin, "binary"}

  # Jason raises (Protocol.UndefinedError, carrying the offending term) on tuple keys or
  # values; that must never escape, so any raise is :invalid.
  defp encode(map) when is_map(map) and not is_struct(map) do
    case Jason.encode(map) do
      {:ok, json} -> {:ok, json, "json"}
      _ -> {:error, :invalid}
    end
  rescue
    _ -> {:error, :invalid}
  catch
    _, _ -> {:error, :invalid}
  end

  defp encode(_), do: {:error, :invalid}

  defp decode(plain, "binary"), do: {:ok, plain}

  defp decode(plain, "json") do
    case Jason.decode(plain) do
      {:ok, map} when is_map(map) -> {:ok, map}
      _ -> {:error, :decryption_failed}
    end
  end

  defp decode(_, _), do: {:error, :decryption_failed}
end
