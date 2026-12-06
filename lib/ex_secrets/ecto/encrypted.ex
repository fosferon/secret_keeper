defmodule ExSecrets.Ecto.Encrypted do
  @moduledoc """
  Inline encrypted Ecto field type (`Ecto.ParameterizedType`).

      field :token, ExSecrets.Ecto.Encrypted, aad: "myapp:accounts:token"
      field :settings, ExSecrets.Ecto.Encrypted, format: :json, aad: "myapp:accounts:settings"

  Options:

    * `:format` - `:binary` (default) or `:json` (value is a map, stored as JSON)
    * `:aad` - fixed string bound into the ciphertext (default `"exsecrets:inline:v2"`)
    * `:key_provider` - a `{module, opts}` config; `nil` (default) uses application env

  Loaded values are `ExSecrets.Value` structs, so `inspect/1` shows them redacted.
  The column must be `:binary` (`bytea`).

  Stored blob: `"ESv2" <> <<byte_size(key_id)::8>> <> key_id <> iv(12) <> tag(16) <> ciphertext`,
  AES-256-GCM directly under the current KEK (no per-value DEK).

  ## Trade-off: no row identity in the AAD

  An inline field has no row id at cast time, so the AAD is the fixed `:aad` string only.
  An attacker with SQL write access can copy a blob between rows, or between columns that
  share the same `:aad`, and it will still decrypt. Use a distinct `:aad` per column.

  ## Failure behaviour

  `load/3` returns `:error` for any failure (bad prefix, truncation, unknown key id, tag
  failure, JSON failure); it never produces an empty value. `dump/3` returns `:error` when
  the current key is unavailable, which makes Ecto raise `Ecto.ChangeError` on insert/update.
  That is intentional: a secret is never written unencrypted. Key rotation: a blob under an
  old key keeps loading while that key remains in the keyring; it is re-encrypted under the
  current key the next time the field is written.
  """
  use Ecto.ParameterizedType

  alias ExSecrets.{Cipher, KeyProvider, Value}

  @magic "ESv2"
  @default_aad "exsecrets:inline:v2"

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

  def dump(%Value{value: value}, _dumper, %{format: format, aad: aad, key_provider: kp}) do
    with {:ok, plain} <- encode(format, value),
         {:ok, key_id} <- KeyProvider.current(kp),
         true <- byte_size(key_id) in 1..255,
         {:ok, key} <- KeyProvider.fetch(key_id, kp) do
      {iv, ct, tag} = Cipher.encrypt(key, plain, aad)
      {:ok, <<@magic, byte_size(key_id)::8, key_id::binary, iv::binary, tag::binary, ct::binary>>}
    else
      _ -> :error
    end
  end

  def dump(_, _, _), do: :error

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
