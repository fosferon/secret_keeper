defmodule SecretKeeper.Store.Ecto do
  @moduledoc "Default `SecretKeeper.Store`: plain Ecto calls against `opts[:repo]`, honouring `opts[:prefix]`."
  @behaviour SecretKeeper.Store

  import Ecto.Query
  alias SecretKeeper.Secret

  # Non-crypto columns only: owner listings never load ciphertext or wrapped keys.
  @listing_fields [
    :id,
    :owner_type,
    :owner_id,
    :name,
    :secret_type,
    :key_id,
    :metadata,
    :use_count,
    :last_used_at,
    :inserted_at,
    :updated_at
  ]

  @impl true
  def get(id, opts) do
    repo = repo!(opts)

    case Ecto.UUID.cast(id) do
      {:ok, uuid} -> found(repo.get(Secret, uuid, rp(opts)))
      :error -> {:error, :not_found}
    end
  end

  @impl true
  def get_for_update(id, opts) do
    repo = repo!(opts)

    case Ecto.UUID.cast(id) do
      {:ok, uuid} ->
        Secret
        |> where([s], s.id == ^uuid)
        |> lock("FOR UPDATE")
        |> repo.one(rp(opts))
        |> found()

      :error ->
        {:error, :not_found}
    end
  end

  @impl true
  def list_by_owner_type(owner_type, opts) do
    repo = repo!(opts)

    {:ok,
     Secret
     |> where([s], s.owner_type == ^owner_type)
     |> order_by([s], s.inserted_at)
     |> select([s], struct(s, ^@listing_fields))
     |> repo.all(rp(opts))}
  end

  @impl true
  def get_by_owner_name(owner_type, owner_id, name, opts) do
    repo = repo!(opts)
    owner_id = to_string(owner_id)

    Secret
    |> where([s], s.owner_type == ^owner_type and s.owner_id == ^owner_id and s.name == ^name)
    |> repo.one(rp(opts))
    |> found()
  end

  # Inside a caller's transaction a unique violation would abort the whole transaction, so
  # the insert runs in a savepoint (as `SecretKeeper` does for touch) and is rolled back to it.
  @impl true
  def insert(changeset, opts) do
    repo = repo!(opts)

    if repo.in_transaction?() do
      repo.query!("SAVEPOINT secret_keeper_insert")

      try do
        case write(:insert, changeset, opts) do
          {:ok, _} = ok ->
            repo.query!("RELEASE SAVEPOINT secret_keeper_insert")
            ok

          error ->
            repo.query!("ROLLBACK TO SAVEPOINT secret_keeper_insert")
            error
        end
      rescue
        e ->
          _ = repo.query("ROLLBACK TO SAVEPOINT secret_keeper_insert")
          reraise e, __STACKTRACE__
      end
    else
      write(:insert, changeset, opts)
    end
  end

  @impl true
  def update(changeset, opts), do: write(:update, changeset, opts)

  @impl true
  def delete(%Secret{} = secret, opts) do
    repo = repo!(opts)

    try do
      {:ok, repo.delete!(secret, rp(opts))}
    rescue
      Ecto.StaleEntryError -> {:error, :not_found}
    end
  end

  @impl true
  def touch(%Secret{id: id}, opts) do
    repo = repo!(opts)
    now = DateTime.utc_now()

    query =
      from(s in Secret,
        where: s.id == ^id,
        select: s,
        update: [inc: [use_count: 1], set: [last_used_at: ^now]]
      )

    case repo.update_all(query, [], rp(opts)) do
      {1, [secret]} -> {:ok, secret}
      _ -> {:error, :not_found}
    end
  end

  @impl true
  def list_by_key_id(key_id, opts) do
    repo = repo!(opts)

    {:ok,
     Secret
     |> where([s], s.key_id == ^key_id)
     |> order_by([s], s.inserted_at)
     |> select([s], struct(s, ^@listing_fields))
     |> repo.all(rp(opts))}
  end

  @impl true
  def transaction(fun, opts), do: repo!(opts).transaction(fun)

  defp write(op, changeset, opts) do
    case apply(repo!(opts), op, [changeset, rp(opts)]) do
      {:ok, secret} ->
        {:ok, secret}

      {:error, %Ecto.Changeset{} = cs} ->
        if conflict?(cs), do: {:error, :conflict}, else: {:error, cs}
    end
  rescue
    Ecto.StaleEntryError -> {:error, :not_found}
  end

  defp conflict?(%Ecto.Changeset{errors: errors}) do
    Enum.any?(errors, fn {_field, {_msg, meta}} -> meta[:constraint] == :unique end)
  end

  defp found(nil), do: {:error, :not_found}
  defp found(secret), do: {:ok, secret}

  defp repo!(opts), do: Keyword.fetch!(opts, :repo)

  defp rp(opts) do
    case Keyword.get(opts, :prefix) do
      nil -> []
      prefix -> [prefix: prefix]
    end
  end
end
