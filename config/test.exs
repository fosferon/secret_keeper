import Config

config :ex_secrets, ecto_repos: [ExSecrets.TestRepo]

config :ex_secrets, ExSecrets.TestRepo,
  username: "postgres",
  password: "postgres",
  hostname: "localhost",
  database: "ex_secrets_test",
  pool: Ecto.Adapters.SQL.Sandbox,
  pool_size: 5,
  log: false

config :logger, level: :warning
