defmodule Mix.Tasks.SecretKeeper.Gen.Key do
  @shortdoc "Create a keyring file or add a key to one"
  @moduledoc """
  Usage: `mix secret_keeper.gen.key PATH [--id ID] [--make-current]`

  Creates the keyring file (mode 0600, regular file, via temp file and rename) if absent,
  otherwise appends a new key. A missing parent directory is created with mode 0700. Prints the key id only, never key material. Refuses an id
  already present. A new file's first key is current; later keys become current only with
  `--make-current`.
  """
  use Mix.Task

  alias SecretKeeper.{Cipher, KeyringFile}

  @impl true
  def run(args) do
    {opts, rest, invalid} =
      OptionParser.parse(args, strict: [id: :string, make_current: :boolean])

    path =
      case {rest, invalid} do
        {[p], []} -> p
        _ -> Mix.raise("usage: mix secret_keeper.gen.key PATH [--id ID] [--make-current]")
      end

    id = opts[:id] || "k" <> Base.encode16(:crypto.strong_rand_bytes(4), case: :lower)

    unless KeyringFile.valid_id?(id),
      do: Mix.raise("invalid key id (use [a-z0-9][a-z0-9_-]{0,31})")

    lock = path <> ".lock"
    ensure_dir!(Path.dirname(path))

    case File.open(lock, [:write, :exclusive]) do
      {:ok, io} ->
        File.close(io)

        try do
          add_key(path, id, opts)
        after
          File.rm(lock)
        end

      {:error, _} ->
        Mix.raise(
          "another secret_keeper.gen.key run holds #{lock}. " <>
            "If no secret_keeper.gen.key run is active (a crashed run leaves the lock behind), " <>
            "remove it with: rm #{lock}"
        )
    end
  end

  # Directories this task creates are owner-only (0700); existing ones are left as they are.
  defp ensure_dir!(dir) do
    missing =
      dir
      |> Path.expand()
      |> Stream.iterate(&Path.dirname/1)
      |> Enum.take_while(&(not File.exists?(&1)))

    for d <- Enum.reverse(missing) do
      case File.mkdir(d) do
        :ok -> File.chmod!(d, 0o700)
        {:error, :eexist} -> :ok
        {:error, posix} -> Mix.raise("cannot create directory #{d}: #{inspect(posix)}")
      end
    end

    :ok
  end

  defp add_key(path, id, opts) do
    key = Cipher.random_key()

    ring =
      case KeyringFile.read(path) do
        {:error, :missing} ->
          %{current: id, keys: %{id => key}}

        {:ok, %{current: current, keys: keys}} ->
          if Map.has_key?(keys, id), do: Mix.raise("key id #{id} already present in keyring")
          %{current: if(opts[:make_current], do: id, else: current), keys: Map.put(keys, id, key)}

        {:error, reason} ->
          Mix.raise("cannot use existing keyring #{path}: #{inspect(reason)}")
      end

    case KeyringFile.write(path, ring) do
      :ok -> Mix.shell().info(id)
      {:error, posix} -> Mix.raise("cannot write keyring #{path}: #{inspect(posix)}")
    end
  end
end
