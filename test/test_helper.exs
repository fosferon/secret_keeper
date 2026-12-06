alias ExSecrets.TestRepo

_ = Ecto.Adapters.Postgres.storage_up(Application.fetch_env!(:ex_secrets, TestRepo))
{:ok, _} = TestRepo.start_link()
migs = [{0, ExSecrets.TestMigration}]
Ecto.Migrator.run(TestRepo, migs, :down, all: true, log: false)
Ecto.Migrator.run(TestRepo, migs, :up, all: true, log: false)
Ecto.Adapters.SQL.Sandbox.mode(TestRepo, :manual)

ExUnit.start()
