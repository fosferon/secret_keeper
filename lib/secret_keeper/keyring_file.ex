defmodule SecretKeeper.KeyringFile do
  @moduledoc """
  Keyring file format: UTF-8 text, `#` comments.

      current <key_id>
      key <key_id> <base64 of 32 bytes>

  A file is only read if it is a regular file (no symlink) with no group/other
  permission bits. A wider mode is refused, never fixed. Nothing here logs or
  returns key material in an error.
  """

  import Bitwise

  @id_re ~r/\A[a-z0-9][a-z0-9_-]{0,31}\z/

  @type keyring :: %{current: String.t(), keys: %{String.t() => <<_::256>>}}
  @type reason ::
          :missing
          | {:mode, String.t()}
          | {:not_regular, atom()}
          | {:read, atom()}
          | :malformed
          | {:invalid_key_length, String.t()}

  @spec valid_id?(term()) :: boolean()
  def valid_id?(id), do: is_binary(id) and Regex.match?(@id_re, id)

  @spec read(Path.t()) :: {:ok, keyring()} | {:error, reason()}
  def read(path) do
    case File.lstat(path) do
      {:ok, %File.Stat{type: :regular, mode: mode}} ->
        if band(mode, 0o077) != 0 do
          {:error, {:mode, "0" <> Integer.to_string(band(mode, 0o777), 8)}}
        else
          case File.read(path) do
            {:ok, text} -> parse(text)
            {:error, posix} -> {:error, {:read, posix}}
          end
        end

      {:ok, %File.Stat{type: type}} ->
        {:error, {:not_regular, type}}

      {:error, :enoent} ->
        {:error, :missing}

      {:error, posix} ->
        {:error, {:read, posix}}
    end
  end

  @spec parse(binary()) ::
          {:ok, keyring()} | {:error, :malformed | {:invalid_key_length, String.t()}}
  def parse(text) when is_binary(text) do
    if String.valid?(text), do: do_parse(text), else: {:error, :malformed}
  end

  defp do_parse(text) do
    lines =
      text
      |> String.split(["\r\n", "\n"])
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == "" or String.starts_with?(&1, "#")))

    result =
      Enum.reduce_while(lines, {[], %{}}, fn line, {currents, keys} ->
        case String.split(line, ~r/\s+/) do
          ["current", id] ->
            if valid_id?(id), do: {:cont, {[id | currents], keys}}, else: {:halt, :malformed}

          ["key", id, b64] ->
            with true <- valid_id?(id),
                 false <- Map.has_key?(keys, id),
                 {:ok, raw} <- Base.decode64(b64) do
              {:cont, {currents, Map.put(keys, id, raw)}}
            else
              _ -> {:halt, :malformed}
            end

          _ ->
            {:halt, :malformed}
        end
      end)

    with {currents, keys} when is_list(currents) <- result,
         [current] <- currents,
         true <- Map.has_key?(keys, current),
         :ok <- check_lengths(keys) do
      {:ok, %{current: current, keys: keys}}
    else
      {:error, _} = err -> err
      _ -> {:error, :malformed}
    end
  end

  defp check_lengths(keys) do
    case Enum.find(keys, fn {_id, k} -> byte_size(k) != 32 end) do
      nil -> :ok
      {id, _} -> {:error, {:invalid_key_length, id}}
    end
  end

  @doc "Serialise a keyring to file text. Contains key material; write only to a 0600 file."
  @spec serialize(keyring()) :: binary()
  def serialize(%{current: current, keys: keys}) do
    key_lines =
      keys
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {id, k} -> "key #{id} #{Base.encode64(k)}\n" end)

    IO.iodata_to_binary(["current #{current}\n" | key_lines])
  end

  @doc """
  Atomically write a keyring: exclusive temp file in the same directory, chmod 0600 before
  any byte is written, then rename into place.
  """
  @spec write(Path.t(), keyring()) :: :ok | {:error, term()}
  def write(path, keyring) do
    dir = Path.dirname(path)
    tmp = Path.join(dir, ".#{Path.basename(path)}.#{System.unique_integer([:positive])}.tmp")

    with :ok <- File.mkdir_p(dir),
         {:ok, io} <- File.open(tmp, [:write, :exclusive, :binary]) do
      result =
        try do
          with :ok <- File.chmod(tmp, 0o600),
               :ok <- IO.binwrite(io, serialize(keyring)),
               :ok <- :file.sync(io) do
            :ok
          end
        after
          File.close(io)
        end

      case result do
        :ok ->
          case File.rename(tmp, path) do
            :ok ->
              sync_dir(dir)

            err ->
              _ = File.rm(tmp)
              err
          end

        err ->
          _ = File.rm(tmp)
          err
      end
    end
  end

  # fsync the parent directory so the rename survives a crash. Some platforms refuse to
  # open or sync a directory; that is tolerated.
  defp sync_dir(dir) do
    case :file.open(String.to_charlist(dir), [:read, :raw]) do
      {:ok, fd} ->
        res = :file.sync(fd)
        :file.close(fd)

        case res do
          :ok -> :ok
          {:error, e} when e in [:einval, :eisdir, :enotsup] -> :ok
          other -> other
        end

      {:error, e} when e in [:einval, :eisdir, :enotsup] ->
        :ok

      other ->
        other
    end
  end
end
