defmodule SecretKeeper.Secret do
  @moduledoc "Ecto schema for the `secret_keeper` table. Binary fields are hidden from `inspect`."
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: true}
  @timestamps_opts [type: :utc_datetime_usec]

  @derive {Inspect, except: [:wrapped_dek, :dek_iv, :dek_tag, :ciphertext, :iv, :tag]}
  schema "secret_keeper" do
    field(:owner_type, :string)
    field(:owner_id, :string)
    field(:name, :string)
    field(:secret_type, :string)
    field(:format, :string, default: "v2")
    field(:key_id, :string)
    field(:wrapped_dek, :binary, redact: true)
    field(:dek_iv, :binary, redact: true)
    field(:dek_tag, :binary, redact: true)
    field(:ciphertext, :binary, redact: true)
    field(:iv, :binary, redact: true)
    field(:tag, :binary, redact: true)
    field(:payload_format, :string)
    field(:metadata, :map, default: %{})
    field(:last_used_at, :utc_datetime_usec)
    field(:use_count, :integer, default: 0)
    timestamps()
  end

  @type t :: %__MODULE__{}

  @cast [:owner_type, :owner_id, :name, :secret_type, :metadata]

  def changeset(%__MODULE__{} = secret, attrs) do
    secret
    |> cast(attrs, @cast)
    |> validate_required([:owner_type, :owner_id, :name, :secret_type])
    |> validate_format(:secret_type, ~r/\A[a-z0-9][a-z0-9_.-]{0,127}\z/)
    |> validate_format(:name, ~r/\A[a-z0-9][a-z0-9_.-]{0,127}\z/)
    |> validate_length(:owner_id, min: 1)
    |> validate_format(:owner_type, ~r/\A[a-z][a-z0-9_]{0,63}\z/)
    |> validate_text([:owner_type, :owner_id, :name, :secret_type])
    |> validate_json_safe(:metadata)
    |> validate_metadata_text()
    |> unique_constraint(:name,
      name: :secret_keeper_owner_type_owner_id_name_index,
      message: "has already been taken"
    )
  end

  defp validate_text(changeset, fields) do
    Enum.reduce(fields, changeset, fn field, cs ->
      validate_change(cs, field, fn _, v ->
        if clean_text?(v), do: [], else: [{field, "must be valid text without NUL"}]
      end)
    end)
  end

  defp validate_metadata_text(changeset) do
    validate_change(changeset, :metadata, fn _, v ->
      if clean_deep?(v), do: [], else: [{:metadata, "must be valid text without NUL"}]
    end)
  end

  defp clean_text?(v) when is_binary(v), do: String.valid?(v) and not String.contains?(v, <<0>>)
  defp clean_text?(_), do: true

  defp clean_deep?(v) when is_binary(v), do: clean_text?(v)

  defp clean_deep?(v) when is_map(v),
    do: Enum.all?(v, fn {k, x} -> clean_deep?(k) and clean_deep?(x) end)

  defp clean_deep?(v) when is_list(v), do: Enum.all?(v, &clean_deep?/1)
  defp clean_deep?(_), do: true

  defp validate_json_safe(changeset, field) do
    validate_change(changeset, field, fn _, value ->
      if json_safe?(value), do: [], else: [{field, "must be JSON-safe"}]
    end)
  end

  # Jason raises Protocol.UndefinedError on tuple keys/values rather than returning an error.
  defp json_safe?(value) do
    match?({:ok, _}, Jason.encode(value))
  rescue
    _ -> false
  catch
    _, _ -> false
  end
end
