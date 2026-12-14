defmodule SecretKeeper.MigrationTest do
  use ExUnit.Case, async: false

  alias SecretKeeper.TestRepo
  alias Ecto.Adapters.SQL.Sandbox

  defmodule Again do
    use Ecto.Migration
    def up, do: SecretKeeper.Migration.up()
    def down, do: :ok
  end

  test "up is safe to run a second time" do
    # The migrator runs in its own process, outside the sandbox.
    Sandbox.mode(TestRepo, :auto)

    try do
      assert [1] = Ecto.Migrator.run(TestRepo, [{1, Again}], :up, all: true, log: false)

      %{rows: [[n]]} =
        TestRepo.query!(
          "SELECT count(*) FROM pg_constraint WHERE conname = 'secret_keeper_payload_format_check'"
        )

      assert n == 1
    after
      TestRepo.query!("DELETE FROM schema_migrations WHERE version = 1")
      Sandbox.mode(TestRepo, :manual)
    end
  end

  test "an invalid prefix raises ArgumentError before any SQL" do
    for bad <- ["a;b", "x\"y", "1abc", "", "a b", :atom, 5] do
      assert_raise ArgumentError, fn -> SecretKeeper.Migration.up(prefix: bad) end
      assert_raise ArgumentError, fn -> SecretKeeper.Migration.down(prefix: bad) end
    end
  end
end
