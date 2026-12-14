defmodule SecretKeeper.Ecto.Encrypted do
  @moduledoc """
  Inline encrypted Ecto field type (`Ecto.ParameterizedType`).

      field :token, SecretKeeper.Ecto.Encrypted, aad: "myapp:accounts:token"
      field :settings, SecretKeeper.Ecto.Encrypted, format: :json, aad: "myapp:accounts:settings"

  Options:

    * `:format` - `:binary` (default) or `:json` (value is a map, stored as JSON)
    * `:aad` - fixed string bound into the ciphertext (default `"exsecrets:inline:v2"`)
    * `:key_provider` - a `{module, opts}` config; `nil` (default) uses application env

  Loaded values are `SecretKeeper.Value` structs, so `inspect/1` shows them redacted.
  The column must be `:binary` (`bytea`).

  Stored blob: `"ESv2" <> <<byte_size(key_id)::8>> <> key_id <> iv(12) <> tag(16) <> ciphertext`,
  AES-256-GCM directly under the current KEK (no per-value DEK).

  ## Trade-off: no row identity in the AAD

  An inline field has no row id at cast time, so the AAD is the fixed `:aad` string only.
  An attacker with SQL write access can copy a blob between rows, or between columns that
  share the same `:aad`, and it will still decrypt. Use a distinct `:aad` per column.

  ## Failure behaviour

  `load/3` returns `:error` for any failure (bad prefix, truncation, unknown key id, tag
  failure, JSON failure); it never produces an empty value.

  `dump/3` encrypts an `SecretKeeper.Value`, a raw binary (`format: :binary`) or a plain map
  (`format: :json`), so a struct built without a changeset (`%Doc{token: "x"}`,
  `Ecto.Changeset.change/2`, `insert_all`) is still stored encrypted. For a value of the
  wrong shape, a map that cannot be JSON-encoded, or an unavailable current key, `dump/3`
  raises `ArgumentError` with the fixed message
  `"SecretKeeper.Ecto.Encrypted: cannot dump value (redacted)"`. It does not return `:error`,
  because Ecto would then raise `Ecto.ChangeError` with the value and the type's params
  (including the key provider opts) in its message. A secret is never written unencrypted.

  Key rotation: a blob under an old key keeps loading while that key remains in the
  keyring; it is re-encrypted under the current key the next time the field is written.
  """
  use Ecto.ParameterizedType

  alias SecretKeeper.{Cipher, KeyProvider, Value}

  @magic "ESv2"
  # Predates the rename to SecretKeeper; bound into existing ciphertexts, never change it.
  @default_aad "exsecrets:inline:v2"
  @refusal "SecretKeeper.Ecto.Encrypted: cannot dump value (redacted)"

  @impl true
  def type(_params), do: :binary

  @impl true
  def init(opts) do
    format = Keyword.get(opts, :format, :binary)
    format in [:binary, :json] || raise ArgumentError, "format must be :binary or :json"
    aad = Keyword.get(opts, :aad, @default_aad)
    is_binary(aad) || raise ArgumentError, "aad must be a binary"
    %{format: format, aad: aad, key_provider: Keyword.get(opts, :key_provider)}
  end

  @impl true
  def cast(nil, _params), do: {:ok, nil}
  def cast(%Value{value: v} = value, %{format: :binary}) when is_binary(v), do: {:ok, value}

  def cast(%Value{value: v} = value, %{format: :json}) when is_map(v) and not is_struct(v),
    do: {:ok, value}

  def cast(%Value{}, _params), do: :error
  def cast(v, %{format: :binary}) when is_binary(v), do: {:ok, Value.wrap(v)}
  def cast(v, %{format: :json}) when is_map(v) and not is_struct(v), do: {:ok, Value.wrap(v)}
  def cast(_, _), do: :error

  @impl true
  def dump(nil, _dumper, _params), do: {:ok, nil}
  def dump(%Value{value: value}, _dumper, params), do: seal(value, params)

  def dump(v, _dumper, params) when is_binary(v) or (is_map(v) and not is_struct(v)),
    do: seal(v, params)

  def dump(_, _, _), do: refuse()

  defp seal(value, %{format: format, aad: aad, key_provider: kp}) do
    with {:ok, plain} <- encode(format, value),
         {:ok, {key_id, key}} <- KeyProvider.current_key(kp),
         true <- byte_size(key_id) in 1..255 do
      {iv, ct, tag} = Cipher.encrypt(key, plain, aad)
      {:ok, <<@magic, byte_size(key_id)::8, key_id::binary, iv::binary, tag::binary, ct::binary>>}
    else
      _ -> refuse()
    end
  end

  # Returning :error would make Ecto raise Ecto.ChangeError, whose message carries the
  # value and the type params (including the key provider opts). Raise a fixed message.
  defp refuse, do: raise(ArgumentError, @refusal)

  @impl true
  def load(nil, _dumper, _params), do: {:ok, nil}

  def load(
        <<@magic, n::8, key_id::binary-size(n), iv::binary-12, tag::binary-16, ct::binary>>,
        _dumper,
        %{format: format, aad: aad, key_provider: kp}
      ) do
    with {:ok, key} <- KeyProvider.fetch(key_id, kp),
         {:ok, plain} <- Cipher.decrypt(key, iv, ct, tag, aad),
         {:ok, value} <- decode(format, plain) do
      {:ok, Value.wrap(value)}
    else
      _ -> :error
    end
  end

  def load(_, _, _), do: :error

  @impl true
  def equal?(nil, nil, _), do: true
  def equal?(%Value{value: a}, %Value{value: b}, _), do: a == b
  def equal?(_, _, _), do: false

  defp encode(:binary, v) when is_binary(v), do: {:ok, v}

  defp encode(:json, v) when is_map(v) do
    case Jason.encode(v) do
      {:ok, json} -> {:ok, json}
      _ -> :error
    end
  rescue
    _ -> :error
  end

  defp encode(_, _), do: :error

  defp decode(:binary, plain), do: {:ok, plain}

  defp decode(:json, plain) do
    case Jason.decode(plain) do
      {:ok, map} when is_map(map) -> {:ok, map}
      _ -> :error
    end
  end
end
