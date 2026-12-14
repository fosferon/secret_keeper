defmodule SecretKeeper.Migration do
  @moduledoc """
  Creates (`up/1`) or drops (`down/1`) the `secret_keeper` and `secret_keeper_audit` tables.
  Call from a host migration. Safe to run more than once. `opts[:prefix]` is passed through to every statement.
  """
  use Ecto.Migration

  def up(opts \\ []) do
    prefix = validate_prefix!(opts[:prefix])

    create_if_not_exists table(:secret_keeper, primary_key: false, prefix: prefix) do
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

    regclass = if prefix, do: ~s("#{prefix}"."secret_keeper"), else: "secret_keeper"

    execute("""
    DO $$ BEGIN
      IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'secret_keeper_payload_format_check'
          AND conrelid = to_regclass('#{regclass}')
      ) THEN
        ALTER TABLE #{qualified(prefix)}
          ADD CONSTRAINT secret_keeper_payload_format_check
          CHECK (payload_format IN ('binary','json'));
      END IF;
    END $$;
    """)

    create_if_not_exists(
      unique_index(:secret_keeper, [:owner_type, :owner_id, :name], prefix: prefix)
    )

    create_if_not_exists(index(:secret_keeper, [:key_id], prefix: prefix))

    create_if_not_exists table(:secret_keeper_audit, prefix: prefix) do
      add(:secret_id, :uuid)
      add(:owner_type, :text)
      add(:owner_id, :text)
      add(:action, :text, null: false)
      add(:actor, :text, null: false)
      add(:reason, :text)
      add(:inserted_at, :utc_datetime_usec, null: false)
    end

    create_if_not_exists(index(:secret_keeper_audit, [:secret_id], prefix: prefix))
  end

  def down(opts \\ []) do
    prefix = validate_prefix!(opts[:prefix])
    drop_if_exists(table(:secret_keeper_audit, prefix: prefix))
    drop_if_exists(table(:secret_keeper, prefix: prefix))
  end

  defp qualified(nil), do: "secret_keeper"
  defp qualified(prefix), do: ~s("#{prefix}"."secret_keeper")

  defp validate_prefix!(nil), do: nil

  defp validate_prefix!(prefix) do
    if is_binary(prefix) and Regex.match?(~r/\A[A-Za-z_][A-Za-z0-9_]*\z/, prefix) do
      prefix
    else
      raise ArgumentError, "invalid secret_keeper migration prefix"
    end
  end
end
