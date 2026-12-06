defmodule ExSecrets.TestRepo do
  use Ecto.Repo, otp_app: :ex_secrets, adapter: Ecto.Adapters.Postgres
end

defmodule ExSecrets.TestMigration do
  use Ecto.Migration

  def up, do: ExSecrets.Migration.up()
  def down, do: ExSecrets.Migration.down()
end
