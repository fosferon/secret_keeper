alias SecretKeeper.TestRepo

_ = Ecto.Adapters.Postgres.storage_up(Application.fetch_env!(:secret_keeper, TestRepo))
{:ok, _} = TestRepo.start_link()
migs = [{0, SecretKeeper.TestMigration}]
Ecto.Migrator.run(TestRepo, migs, :up, all: true, log: false)
Ecto.Adapters.SQL.Sandbox.mode(TestRepo, :manual)

ExUnit.start()
