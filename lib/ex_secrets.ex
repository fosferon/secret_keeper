defmodule ExSecrets do
  @moduledoc """
  Encrypted-at-rest secrets, referenced by id.

  Configuration (all keys overridable per call in `opts`):

      config :ex_secrets,
        repo: MyApp.Repo,
        prefix: nil,
        key_provider: {ExSecrets.KeyProvider.File, path: "/etc/keyring"},
        policy: ExSecrets.Policy.SystemOnly,
        audit_sink: ExSecrets.AuditSink.Ecto,
        store: ExSecrets.Store.Ecto

  Every function returns `{:error, atom}` on failure, always one of `:not_found`,
  `:decryption_failed`, `:key_unavailable`, `:unauthorized`, `:invalid`, `:conflict`
  (anything else is reported as `:invalid`); none raises on bad input.
  Each action (`put`, `update`, `fetch`, `describe`, `delete`, `orphans`) is wrapped in
  `:telemetry.span([:ex_secrets, action], ...)` with metadata limited to `secret_id`,
  `owner_type`, `action` and `result`.

  ## Audit actions

  `create`, `update`, `fetch`, `fetch_failed`, `delete`, `denied`, `rewrap`. An unauthorized
  `put`/`update`/`delete`/`describe` writes `denied` with the attempted action as reason; an
  unauthorized `fetch` writes `fetch_failed` with reason `unauthorized`.

  ## Notes

  Owner ids are stored via `to_string/1` (atoms and booleans are accepted as text).
  `:not_found` is answered before the policy check (ids are random UUIDs; accepted).
  `orphans/3` is maintenance and applies no policy. `fetch` touches the row best-effort: a
  failing touch never fails the fetch.
  """

  alias ExSecrets.{Envelope, Secret, Value}

  @type owner :: {String.t(), term}
  @type reason ::
          :not_found
          | :decryption_failed
          | :key_unavailable
          | :unauthorized
          | :invalid
          | :conflict

  @defaults [
    prefix: nil,
    policy: ExSecrets.Policy.SystemOnly,
    audit_sink: ExSecrets.AuditSink.Ecto,
    store: ExSecrets.Store.Ecto
  ]

  @doc "Seals and stores `value` (binary or plain map). Options: `:actor`, `:metadata`."
  @spec put(owner, String.t(), String.t(), binary | map, keyword) ::
          {:ok, Ecto.UUID.t()} | {:error, reason}
  def put(owner, name, secret_type, value, opts \\ []) do
    cfg = config(opts)
    {type, owner_id} = owner_parts(owner)
    meta = %{secret_id: nil, owner_type: type, action: :put}

    traced(:put, meta, fn ->
      with :ok <- require_repo(cfg),
           :ok <- valid_value(value),
           true <- (is_binary(type) and is_binary(owner_id)) || {:error, :invalid},
           attrs = %{
             owner_type: type,
             owner_id: owner_id,
             name: name,
             secret_type: secret_type,
             metadata: Keyword.get(opts, :metadata, %{})
           },
           %Ecto.Changeset{valid?: true} = cs <- Secret.changeset(%Secret{}, attrs) do
        id = Ecto.UUID.generate()
        struct = %{Ecto.Changeset.apply_changes(cs) | id: id}
        meta = %{meta | secret_id: id}

        with :ok <- authorize(cfg, opts, :put, meta_for(struct), struct),
             {:ok, sealed} <- Envelope.seal(struct, Value.wrap(value), cfg.key_provider),
             {:ok, row} <-
               cfg.store.insert(Ecto.Changeset.change(cs, crypto(sealed, id)), cfg.store_opts) do
          audit(cfg, opts, :create, row, nil)
          {{:ok, row.id}, meta}
        else
          {:error, reason} -> {{:error, reason}, meta}
        end
      else
        {:error, reason} -> {{:error, reason}, meta}
        _ -> {{:error, :invalid}, meta}
      end
    end)
  end

  @doc "Re-encrypts `id` with `value` under a new DEK and IVs, in one locking transaction."
  @spec update(String.t(), binary | map, keyword) :: {:ok, Ecto.UUID.t()} | {:error, reason}
  def update(id, value, opts \\ []) do
    cfg = config(opts)
    meta = %{secret_id: safe_id(id), owner_type: nil, action: :update}

    traced(:update, meta, fn ->
      with :ok <- require_repo(cfg),
           :ok <- valid_value(value),
           {:ok, result} <-
             cfg.store.transaction(
               fn -> do_update(cfg, opts, id, value, meta) end,
               cfg.store_opts
             ) do
        result
      else
        {:error, reason} -> {{:error, reason}, meta}
      end
    end)
  end

  defp do_update(cfg, opts, id, value, meta) do
    case cfg.store.get_for_update(id, cfg.store_opts) do
      {:ok, secret} ->
        meta = %{meta | secret_id: secret.id, owner_type: secret.owner_type}

        with :ok <- authorize(cfg, opts, :update, meta_for(secret), secret),
             {:ok, sealed} <- Envelope.seal(secret, Value.wrap(value), cfg.key_provider),
             {:ok, row} <-
               cfg.store.update(
                 Ecto.Changeset.change(secret, crypto(sealed, secret.id)),
                 cfg.store_opts
               ) do
          audit(cfg, opts, :update, row, nil)
          {{:ok, row.id}, meta}
        else
          {:error, reason} -> {{:error, reason}, meta}
        end

      {:error, reason} ->
        {{:error, reason}, meta}
    end
  end

  @doc "Decrypts `id` into an `ExSecrets.Value`; touches the row (best-effort) on success."
  @spec fetch(String.t(), keyword) :: {:ok, Value.t()} | {:error, reason}
  def fetch(id, opts \\ []) do
    cfg = config(opts)
    meta = %{secret_id: safe_id(id), owner_type: nil, action: :fetch}

    traced(:fetch, meta, fn ->
      with :ok <- require_repo(cfg),
           {:ok, secret} <- cfg.store.get(id, cfg.store_opts) do
        meta = %{meta | secret_id: secret.id, owner_type: secret.owner_type}

        with :ok <- authorize_fetch(cfg, opts, secret),
             {:ok, value} <- Envelope.open(secret, cfg.key_provider) do
          touch(cfg, secret)
          audit(cfg, opts, :fetch, secret, nil)
          {{:ok, value}, meta}
        else
          {:error, reason} ->
            reason = normalize(reason)
            audit(cfg, opts, :fetch_failed, secret, reason)
            {{:error, reason}, meta}
        end
      else
        {:error, reason} -> {{:error, reason}, meta}
      end
    end)
  end

  @doc "Metadata for `id`; never the value or any crypto field. Policy action `:describe`."
  @spec describe(String.t(), keyword) :: {:ok, map} | {:error, reason}
  def describe(id, opts \\ []) do
    cfg = config(opts)
    meta = %{secret_id: safe_id(id), owner_type: nil, action: :describe}

    traced(:describe, meta, fn ->
      with :ok <- require_repo(cfg),
           {:ok, secret} <- cfg.store.get(id, cfg.store_opts) do
        meta = %{meta | secret_id: secret.id, owner_type: secret.owner_type}

        case authorize(cfg, opts, :describe, meta_for(secret), secret) do
          :ok -> {{:ok, describe_map(secret)}, meta}
          {:error, reason} -> {{:error, reason}, meta}
        end
      else
        {:error, reason} -> {{:error, reason}, meta}
      end
    end)
  end

  @doc "Deletes `id`."
  @spec delete(String.t(), keyword) :: :ok | {:error, reason}
  def delete(id, opts \\ []) do
    cfg = config(opts)
    meta = %{secret_id: safe_id(id), owner_type: nil, action: :delete}

    traced(:delete, meta, fn ->
      with :ok <- require_repo(cfg),
           {:ok, secret} <- cfg.store.get(id, cfg.store_opts) do
        meta = %{meta | secret_id: secret.id, owner_type: secret.owner_type}

        with :ok <- authorize(cfg, opts, :delete, meta_for(secret), secret),
             {:ok, _} <- cfg.store.delete(secret, cfg.store_opts) do
          audit(cfg, opts, :delete, secret, nil)
          {:ok, meta}
        else
          {:error, reason} -> {{:error, reason}, meta}
        end
      else
        {:error, reason} -> {{:error, reason}, meta}
      end
    end)
  end

  @doc """
  Secrets of `owner_type` whose owner id is not in `existing_owner_ids` (ids compared as
  text). Maintenance: applies no policy and deletes nothing.
  """
  @spec orphans(String.t(), [term], keyword) :: {:ok, [map]} | {:error, reason}
  def orphans(owner_type, existing_owner_ids, opts \\ []) do
    cfg = config(opts)
    meta = %{secret_id: nil, owner_type: safe_type(owner_type), action: :orphans}

    traced(:orphans, meta, fn ->
      with :ok <- require_repo(cfg),
           true <-
             (valid_type?(owner_type) and proper_list?(existing_owner_ids)) || {:error, :invalid},
           {:ok, ids} <- to_texts(existing_owner_ids),
           {:ok, rows} <- cfg.store.list_by_owner_type(owner_type, cfg.store_opts) do
        known = MapSet.new(ids)

        {{:ok,
          rows |> Enum.reject(&MapSet.member?(known, &1.owner_id)) |> Enum.map(&describe_map/1)},
         meta}
      else
        {:error, reason} -> {{:error, reason}, meta}
        _ -> {{:error, :invalid}, meta}
      end
    end)
  end

  # -- internals --------------------------------------------------------------------------

  defp config(opts) do
    get = fn key ->
      case Keyword.fetch(opts, key) do
        {:ok, v} -> v
        :error -> Application.get_env(:ex_secrets, key, @defaults[key])
      end
    end

    repo = get.(:repo)

    %{
      repo: repo,
      key_provider: get.(:key_provider),
      policy: get.(:policy),
      audit_sink: get.(:audit_sink),
      store: get.(:store),
      store_opts: [repo: repo, prefix: get.(:prefix)]
    }
  end

  defp require_repo(%{repo: repo}) when is_atom(repo) and not is_nil(repo), do: :ok
  defp require_repo(_), do: {:error, :invalid}

  defp valid_value(v) when is_binary(v), do: :ok
  defp valid_value(v) when is_map(v) and not is_struct(v), do: :ok
  defp valid_value(_), do: {:error, :invalid}

  defp owner_parts({type, id}) when is_binary(type) do
    {type, to_text(id)}
  end

  defp owner_parts(_), do: {nil, nil}

  defp to_text(id) when is_binary(id) or is_atom(id) or is_number(id), do: to_string(id)
  defp to_text(_), do: nil

  defp authorize(cfg, opts, action, meta, %Secret{} = secret) do
    actor = Keyword.get(opts, :actor, :system)

    case cfg.policy.authorize(actor, action, meta) do
      :ok ->
        :ok

      _ ->
        audit_denied(cfg, opts, action, secret)
        {:error, :unauthorized}
    end
  end

  # A denied put never stored its generated id, so the row carries no secret_id; the
  # attempted name (already validated by the changeset) goes in the reason.
  defp audit_denied(cfg, opts, :put, secret),
    do: audit(cfg, opts, :denied, %{secret | id: nil}, "put:" <> secret.name)

  defp audit_denied(cfg, opts, action, secret), do: audit(cfg, opts, :denied, secret, action)

  defp authorize_fetch(cfg, opts, secret) do
    case cfg.policy.authorize(Keyword.get(opts, :actor, :system), :fetch, meta_for(secret)) do
      :ok -> :ok
      _ -> {:error, :unauthorized}
    end
  end

  # Best-effort: never fails or poisons the caller's transaction.
  defp touch(cfg, secret) do
    repo = cfg.repo

    if repo.in_transaction?() do
      repo.query!("SAVEPOINT ex_secrets_touch")

      try do
        {:ok, _} = cfg.store.touch(secret, cfg.store_opts)
        repo.query!("RELEASE SAVEPOINT ex_secrets_touch")
      rescue
        _ -> _ = repo.query("ROLLBACK TO SAVEPOINT ex_secrets_touch")
      catch
        _, _ -> _ = repo.query("ROLLBACK TO SAVEPOINT ex_secrets_touch")
      end
    else
      cfg.store.touch(secret, cfg.store_opts)
    end

    :ok
  rescue
    _ -> :ok
  catch
    _, _ -> :ok
  end

  defp proper_list?([]), do: true
  defp proper_list?([_ | t]), do: proper_list?(t)
  defp proper_list?(_), do: false

  defp valid_type?(t), do: is_binary(t) and t != ""
  defp safe_type(t) when is_binary(t), do: t
  defp safe_type(_), do: nil

  defp to_texts(list) do
    Enum.reduce_while(list, {:ok, []}, fn id, {:ok, acc} ->
      case to_text(id) do
        nil -> {:halt, {:error, :invalid}}
        t -> {:cont, {:ok, [t | acc]}}
      end
    end)
  end

  @errors [:not_found, :decryption_failed, :key_unavailable, :unauthorized, :invalid, :conflict]
  defp normalize(r) when r in @errors, do: r
  defp normalize(_), do: :invalid

  defp meta_for(%Secret{} = s),
    do: %{
      secret_id: s.id,
      owner_type: s.owner_type,
      owner_id: s.owner_id,
      name: s.name,
      secret_type: s.secret_type
    }

  defp crypto(sealed, id) do
    sealed
    |> Map.take([
      :key_id,
      :wrapped_dek,
      :dek_iv,
      :dek_tag,
      :ciphertext,
      :iv,
      :tag,
      :payload_format,
      :format
    ])
    |> Map.put(:id, id)
  end

  defp audit(cfg, opts, action, %Secret{} = s, reason) do
    cfg.audit_sink.record(
      %{
        secret_id: s.id,
        owner_type: s.owner_type,
        owner_id: s.owner_id,
        action: action,
        actor: Keyword.get(opts, :actor, :system),
        reason: reason
      },
      cfg.store_opts
    )
  end

  defp describe_map(%Secret{} = s) do
    Map.take(s, [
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
    ])
  end

  defp safe_id(id) do
    case is_binary(id) && Ecto.UUID.cast(id) do
      {:ok, uuid} -> uuid
      _ -> nil
    end
  end

  # fun returns {result, final_meta}; errors are normalised here.
  defp traced(action, start_meta, fun) do
    :telemetry.span([:ex_secrets, action], start_meta, fn ->
      {result, meta} = fun.()

      result =
        case result do
          {:error, r} -> {:error, normalize(r)}
          other -> other
        end

      tag = with {:error, r} <- result, do: r, else: (_ -> :ok)
      {result, Map.put(meta, :result, tag)}
    end)
  end
end
