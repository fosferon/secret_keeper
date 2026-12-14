import Config

config :secret_keeper, ecto_repos: [SecretKeeper.TestRepo]

config :secret_keeper, SecretKeeper.TestRepo,
  username: "postgres",
  password: "postgres",
  hostname: "localhost",
  database: "secret_keeper_test",
  pool: Ecto.Adapters.SQL.Sandbox,
  pool_size: 5,
  log: false

config :logger, level: :warning
