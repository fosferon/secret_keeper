defmodule Mix.Tasks.ExSecrets.Rewrap do
  @shortdoc "Re-wrap every secret from one key id to another"
  @moduledoc """
  Usage: `mix ex_secrets.rewrap FROM_KEY_ID TO_KEY_ID`

  Starts the host application, then calls `ExSecrets.rewrap/3` using the `:repo` and key
  provider from the `:ex_secrets` configuration. Prints only the number of secrets rewrapped
  and the two key ids. Exits non-zero on any error (a partial failure reports how many rows
  were already rewrapped; re-running resumes).
  """
  use Mix.Task

  @impl true
  def run(args) do
    {from, to} =
      case OptionParser.parse(args, strict: []) do
        {[], [from, to], []} -> {from, to}
        _ -> Mix.raise("usage: mix ex_secrets.rewrap FROM_KEY_ID TO_KEY_ID")
      end

    Mix.Task.run("app.start")

    if is_nil(Application.get_env(:ex_secrets, :repo)),
      do: Mix.raise("config :ex_secrets, :repo is not set")

    case ExSecrets.rewrap(from, to) do
      {:ok, count} ->
        Mix.shell().info("rewrapped #{count} secret(s) from #{from} to #{to}")

      {:error, {:partial, done, reason}} ->
        Mix.raise(
          "rewrap #{from} -> #{to} stopped: #{reason} (#{done} secret(s) already rewrapped)"
        )

      {:error, reason} ->
        Mix.raise("rewrap #{from} -> #{to} failed: #{reason}")
    end
  end
end
