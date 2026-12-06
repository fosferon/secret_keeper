defmodule ExSecrets.Migration do
  @moduledoc """
  Creates (`up/1`) or drops (`down/1`) the `ex_secrets` and `ex_secrets_audit` tables.
  Call from a host migration. `opts[:prefix]` is passed through to every statement.
  """
  use Ecto.Migration

  def up(opts \\ []) do
    prefix = opts[:prefix]

    create_if_not_exists table(:ex_secrets, primary_key: false, prefix: prefix) do
      add(:id, :uuid, primary_key: true)
      add(:owner_type, :text, null: false)
      add(:owner_id, :text, null: false)
      add(:name, :text, null: false)
      add(:secret_type, :text, null: false)
      add(:format, :text, null: false, default: "v2")
      add(:key_id, :text, null: false)
      add(:wrapped_dek, :bytea, null: false)
      add(:dek_iv, :bytea, null: false)
      add(:dek_tag, :bytea, null: false)
      add(:ciphertext, :bytea, null: false)
      add(:iv, :bytea, null: false)
      add(:tag, :bytea, null: false)
      add(:payload_format, :text, null: false)
      add(:metadata, :map, null: false, default: %{})
      add(:last_used_at, :utc_datetime_usec)
      add(:use_count, :integer, null: false, default: 0)
      timestamps(type: :utc_datetime_usec)
    end

    create(
      constraint(:ex_secrets, :ex_secrets_payload_format_check,
        check: "payload_format IN ('binary','json')",
        prefix: prefix
      )
    )

    create_if_not_exists(
      unique_index(:ex_secrets, [:owner_type, :owner_id, :name], prefix: prefix)
    )

    create_if_not_exists(index(:ex_secrets, [:key_id], prefix: prefix))

    create_if_not_exists table(:ex_secrets_audit, prefix: prefix) do
      add(:secret_id, :uuid)
      add(:owner_type, :text)
      add(:owner_id, :text)
      add(:action, :text, null: false)
      add(:actor, :text, null: false)
      add(:reason, :text)
      add(:inserted_at, :utc_datetime_usec, null: false)
    end

    create_if_not_exists(index(:ex_secrets_audit, [:secret_id], prefix: prefix))
  end

  def down(opts \\ []) do
    prefix = opts[:prefix]
    drop_if_exists(table(:ex_secrets_audit, prefix: prefix))
    drop_if_exists(table(:ex_secrets, prefix: prefix))
  end
end
