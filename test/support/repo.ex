defmodule SecretKeeper.TestRepo do
  use Ecto.Repo, otp_app: :secret_keeper, adapter: Ecto.Adapters.Postgres
end

defmodule SecretKeeper.TestMigration do
  use Ecto.Migration

  def up, do: SecretKeeper.Migration.up()
  def down, do: SecretKeeper.Migration.down()
end
