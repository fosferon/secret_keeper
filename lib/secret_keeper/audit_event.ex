defmodule SecretKeeper.AuditEvent do
  @moduledoc "Audit row for every use of a secret. Never carries secret material."
  use Ecto.Schema

  @primary_key {:id, :id, autogenerate: true}
  schema "secret_keeper_audit" do
    field(:secret_id, Ecto.UUID)
    field(:owner_type, :string)
    field(:owner_id, :string)
    field(:action, :string)
    field(:actor, :string)
    field(:reason, :string)
    field(:inserted_at, :utc_datetime_usec)
  end
end
