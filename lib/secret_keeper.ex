defmodule SecretKeeper do
  @moduledoc """
  Encrypted-at-rest secrets, referenced by id.

  Configuration (all keys overridable per call in `opts`):

      config :secret_keeper,
        repo: MyApp.Repo,
        prefix: nil,
        key_provider: {SecretKeeper.KeyProvider.File, path: "/etc/keyring"},
        policy: SecretKeeper.Policy.SystemOnly,
        audit_sink: SecretKeeper.AuditSink.Ecto,
        store: SecretKeeper.Store.Ecto

  Every function returns `{:error, atom}` on failure, always one of `:not_found`,
  `:decryption_failed`, `:key_unavailable`, `:unauthorized`, `:invalid`, `:conflict`
  (anything else is reported as `:invalid`); none raises on bad input, and a non-list `opts`
  is `{:error, :invalid}`. The one exception is
  `rewrap/3`, which can return `{:error, {:partial, done_count, reason}}` after a mid-run failure.
  Each action (`put`, `update`, `fetch`, `describe`, `lookup`, `delete`, `orphans`) is wrapped in
  `:telemetry.span([:secret_keeper, action], ...)` (`rewrap` included; a partial failure reports the inner reason as `result`) with metadata limited to `secret_id`,
  `owner_type`, `action` and `result`.

  ## Audit actions

  `create`, `update`, `fetch`, `fetch_failed`, `delete`, `denied`, `rewrap`, `rewrap_failed` (a row that failed mid-rewrap; reason is the error atom). An unauthorized
  `put`/`update`/`delete`/`describe` writes `denied` with the attempted action as reason; an
  unauthorized `fetch` writes `fetch_failed` with reason `unauthorized`.

  ## Notes

  Owner ids are stored via `to_string/1` (atoms and booleans are accepted as text).
  `:not_found` is answered before the policy check (ids are random UUIDs; accepted).
  `orphans/3` is maintenance and applies no policy. `fetch` touches the row best-effort: a
  failing touch never fails the fetch. A `fetch` failing with `:decryption_failed` or
  `:key_unavailable` logs a warning with the secret id and reason only.
  """

  alias SecretKeeper.{Envelope, KeyProvider, KeyringFile, Secret, Value}

  require Logger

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
    policy: SecretKeeper.Policy.SystemOnly,
    audit_sink: SecretKeeper.AuditSink.Ecto,
    store: SecretKeeper.Store.Ecto
  ]

  @doc "Seals and stores `value` (binary or plain map). Options: `:actor`, `:metadata`."
  @spec put(owner, String.t(), String.t(), binary | map, keyword) ::
          {:ok, Ecto.UUID.t()} | {:error, reason}
  def put(owner, name, secret_type, value, opts \\ [])
  def put(_, _, _, _, opts) when not is_list(opts), do: {:error, :invalid}

  def put(owner, name, secret_type, value, opts) do
    cfg = config(opts)
    warn_no_provider(cfg)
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
  def update(id, value, opts \\ [])
  def update(_, _, opts) when not is_list(opts), do: {:error, :invalid}

  def update(id, value, opts) do
    cfg = config(opts)
    warn_no_provider(cfg)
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

  @doc "Decrypts `id` into an `SecretKeeper.Value`; touches the row (best-effort) on success."
  @spec fetch(String.t(), keyword) :: {:ok, Value.t()} | {:error, reason}
  def fetch(id, opts \\ [])
  def fetch(_, opts) when not is_list(opts), do: {:error, :invalid}

  def fetch(id, opts) do
    cfg = config(opts)
    warn_no_provider(cfg)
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

            if reason in [:decryption_failed, :key_unavailable],
              do:
                Logger.warning(
                  "secret_keeper fetch failed (secret_id=#{secret.id} reason=#{reason})"
                )

            audit(cfg, opts, :fetch_failed, secret, reason)
            {{:error, reason}, meta}
        end
      else
        {:error, reason} -> {{:error, reason}, meta}
      end
    end)
  end

  @doc """
  Health check: `:ok` when the current key id resolves and its key can be fetched from the
  configured provider, else `{:error, :key_unavailable}`. Decrypts nothing, writes no audit
  row and needs no repo.
  """
  @spec key_status(keyword) :: :ok | {:error, :key_unavailable | :invalid}
  def key_status(opts \\ [])
  def key_status(opts) when not is_list(opts), do: {:error, :invalid}

  def key_status(opts) do
    cfg = config(opts)
    warn_no_provider(cfg)

    case KeyProvider.current_key(cfg.key_provider) do
      {:ok, _} -> :ok
      _ -> {:error, :key_unavailable}
    end
  end

  @doc """
  Metadata for `id`; never the value or any crypto field. Policy action `:describe`.

  The map includes `key_available`: `true` when the row's `key_id` can be fetched from the
  key provider. Decrypts nothing, writes no audit row (except `denied`) and does not touch.
  """
  @spec describe(String.t(), keyword) :: {:ok, map} | {:error, reason}
  def describe(id, opts \\ [])
  def describe(_, opts) when not is_list(opts), do: {:error, :invalid}

  def describe(id, opts) do
    cfg = config(opts)
    warn_no_provider(cfg)
    meta = %{secret_id: safe_id(id), owner_type: nil, action: :describe}

    traced(:describe, meta, fn ->
      with :ok <- require_repo(cfg),
           {:ok, secret} <- cfg.store.get(id, cfg.store_opts) do
        meta = %{meta | secret_id: secret.id, owner_type: secret.owner_type}

        case authorize(cfg, opts, :describe, meta_for(secret), secret) do
          :ok ->
            {{:ok, Map.put(describe_map(secret), :key_available, key_available?(cfg, secret))},
             meta}

          {:error, reason} ->
            {{:error, reason}, meta}
        end
      else
        {:error, reason} -> {{:error, reason}, meta}
      end
    end)
  end

  @doc """
  The id of the secret named `name` for `owner`, or `{:error, :not_found}`. Policy action
  `:describe` with meta `%{owner_type, owner_id, name}`, checked before the store is read, so
  a denied actor gets `:unauthorized` whether or not the secret exists; a denial audits
  `denied` with reason `lookup` and no secret id. Decrypts nothing.
  """
  @spec lookup(owner, String.t(), keyword) ::
          {:ok, Ecto.UUID.t()} | {:error, :not_found | :invalid | :unauthorized}
  def lookup(owner, name, opts \\ [])
  def lookup(_, _, opts) when not is_list(opts), do: {:error, :invalid}

  def lookup(owner, name, opts) do
    cfg = config(opts)
    {type, owner_id} = owner_parts(owner)
    meta = %{secret_id: nil, owner_type: safe_type(type), action: :lookup}

    traced(:lookup, meta, fn ->
      with :ok <- require_repo(cfg),
           true <- Enum.all?([type, owner_id, name], &clean_text?/1) || {:error, :invalid},
           :ok <- authorize_lookup(cfg, opts, type, owner_id, name),
           {:ok, secret} <-
             cfg.store.get_by_owner_name(type, owner_id, name, cfg.store_opts) do
        {{:ok, secret.id}, %{meta | secret_id: secret.id, owner_type: secret.owner_type}}
      else
        {:error, reason} -> {{:error, reason}, meta}
      end
    end)
  end

  # Authorised before the store is read, so a denial does not reveal whether the secret
  # exists; the audit row carries the owner but no secret id.
  defp authorize_lookup(cfg, opts, type, owner_id, name) do
    meta = %{owner_type: type, owner_id: owner_id, name: name}

    case cfg.policy.authorize(Keyword.get(opts, :actor, :system), :describe, meta) do
      :ok ->
        :ok

      _ ->
        audit(cfg, opts, :denied, %Secret{owner_type: type, owner_id: owner_id}, "lookup")
        {:error, :unauthorized}
    end
  end

  defp clean_text?(v),
    do: is_binary(v) and v != "" and String.valid?(v) and not String.contains?(v, <<0>>)

  @doc "Deletes `id`."
  @spec delete(String.t(), keyword) :: :ok | {:error, reason}
  def delete(id, opts \\ [])
  def delete(_, opts) when not is_list(opts), do: {:error, :invalid}

  def delete(id, opts) do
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
  def orphans(owner_type, existing_owner_ids, opts \\ [])
  def orphans(_, _, opts) when not is_list(opts), do: {:error, :invalid}

  def orphans(owner_type, existing_owner_ids, opts) do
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

  @doc """
  Moves every secret wrapped under `from_key_id` to `to_key_id` by re-wrapping its DEK.
  `ciphertext`, `iv` and `tag` are left byte-identical. Returns `{:ok, count}`.

  Each row is rewrapped in its own transaction that first loads it `FOR UPDATE` (as `update`
  does), so a concurrent `update` cannot leave a wrap for an old DEK beside a new ciphertext.
  The target key must be in the keyring before anything is touched (`:key_unavailable`
  otherwise). Policy (action `:rewrap`, actor from `opts`, default `:system`) is checked
  once, before any write; a denial audits `denied` with reason `rewrap`. One `rewrap` audit
  row per rewrapped secret. `from_key_id == to_key_id` is `{:ok, 0}`; ids that do not match
  the keyring id format are `{:error, :invalid}`.

  This is the one function whose error is not a bare atom: a failure on a row stops the run
  and returns `{:error, {:partial, done_count, reason}}`, with `reason` one of the usual
  atoms and `done_count` rows already rewrapped (re-running resumes, as done rows no longer
  match `from_key_id`).
  """
  @spec rewrap(String.t(), String.t(), keyword) ::
          {:ok, non_neg_integer}
          | {:error, reason}
          | {:error, {:partial, non_neg_integer, reason}}
  def rewrap(from_key_id, to_key_id, opts \\ [])
  def rewrap(_, _, opts) when not is_list(opts), do: {:error, :invalid}

  def rewrap(from_key_id, to_key_id, opts) do
    cfg = config(opts)
    warn_no_provider(cfg)
    meta = %{secret_id: nil, owner_type: nil, action: :rewrap}

    traced(:rewrap, meta, fn ->
      with :ok <- require_repo(cfg),
           :ok <- valid_key_id(from_key_id),
           :ok <- valid_key_id(to_key_id) do
        if from_key_id == to_key_id,
          do: {{:ok, 0}, meta},
          else: {do_rewrap(cfg, opts, from_key_id, to_key_id), meta}
      else
        {:error, reason} -> {{:error, reason}, meta}
      end
    end)
  end

  defp valid_key_id(id),
    do: if(KeyringFile.valid_id?(id), do: :ok, else: {:error, :invalid})

  defp do_rewrap(cfg, opts, from, to) do
    with :ok <- authorize_rewrap(cfg, opts, from, to),
         {:ok, _} <- KeyProvider.fetch(to, cfg.key_provider),
         {:ok, rows} <- cfg.store.list_by_key_id(from, cfg.store_opts) do
      rewrap_rows(cfg, opts, rows, from, to, 0)
    end
  end

  defp authorize_rewrap(cfg, opts, from, to) do
    actor = Keyword.get(opts, :actor, :system)

    case cfg.policy.authorize(actor, :rewrap, %{from_key_id: from, to_key_id: to}) do
      :ok ->
        :ok

      _ ->
        cfg.audit_sink.record(
          %{secret_id: nil, action: :denied, actor: actor, reason: "rewrap"},
          cfg.store_opts
        )

        {:error, :unauthorized}
    end
  end

  defp rewrap_rows(_cfg, _opts, [], _from, _to, done), do: {:ok, done}

  defp rewrap_rows(cfg, opts, [%{id: id} = listed | rest], from, to, done) do
    result =
      try do
        cfg.store.transaction(fn -> rewrap_row(cfg, opts, id, from, to) end, cfg.store_opts)
      rescue
        _ -> {:error, :invalid}
      catch
        _, _ -> {:error, :invalid}
      end

    case result do
      {:ok, :rewrapped} ->
        rewrap_rows(cfg, opts, rest, from, to, done + 1)

      {:ok, :skipped} ->
        rewrap_rows(cfg, opts, rest, from, to, done)

      {:ok, {:error, reason}} ->
        rewrap_failed(cfg, opts, listed, done, normalize(reason))

      {:error, reason} ->
        rewrap_failed(cfg, opts, listed, done, normalize(reason))
    end
  end

  defp rewrap_failed(cfg, opts, listed, done, reason) do
    Logger.warning("secret_keeper rewrap failed (secret_id=#{listed.id} reason=#{reason})")
    audit(cfg, opts, :rewrap_failed, listed, reason)
    {:error, {:partial, done, reason}}
  end

  # Reloads under lock; the listing snapshot may be stale. Rows deleted or already moved
  # since the listing, or now under any key other than `from`, are skipped.
  defp rewrap_row(cfg, opts, id, from, to) do
    case cfg.store.get_for_update(id, cfg.store_opts) do
      {:ok, %Secret{key_id: ^from} = secret} ->
        with {:ok, sealed} <- Envelope.rewrap(secret, to, cfg.key_provider),
             {:ok, row} <-
               cfg.store.update(
                 Ecto.Changeset.change(secret, crypto(sealed, secret.id)),
                 cfg.store_opts
               ) do
          audit(cfg, opts, :rewrap, row, nil)
          :rewrapped
        end

      {:ok, _} ->
        :skipped

      {:error, :not_found} ->
        :skipped

      {:error, reason} ->
        {:error, reason}
    end
  end

  # -- internals --------------------------------------------------------------------------

  defp config(opts) do
    get = fn key ->
      case Keyword.fetch(opts, key) do
        {:ok, v} -> v
        :error -> Application.get_env(:secret_keeper, key, @defaults[key])
      end
    end

    repo = get.(:repo)
    key_provider = get.(:key_provider)

    %{
      repo: repo,
      key_provider: key_provider,
      policy: get.(:policy),
      audit_sink: get.(:audit_sink),
      store: get.(:store),
      store_opts: [repo: repo, prefix: get.(:prefix)]
    }
  end

  defp key_available?(cfg, %Secret{key_id: key_id}) when is_binary(key_id),
    do: match?({:ok, _}, KeyProvider.fetch(key_id, cfg.key_provider))

  defp key_available?(_cfg, _secret), do: false

  # Called only on paths that need a key (put, update, fetch, rewrap, key_status and
  # describe's key_available), once per call.
  defp warn_no_provider(%{key_provider: nil}),
    do: Logger.warning("secret_keeper: no :key_provider configured")

  defp warn_no_provider(_cfg), do: :ok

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
      repo.query!("SAVEPOINT secret_keeper_touch")

      try do
        {:ok, _} = cfg.store.touch(secret, cfg.store_opts)
        repo.query!("RELEASE SAVEPOINT secret_keeper_touch")
      rescue
        _ -> _ = repo.query("ROLLBACK TO SAVEPOINT secret_keeper_touch")
      catch
        _, _ -> _ = repo.query("ROLLBACK TO SAVEPOINT secret_keeper_touch")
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
    :telemetry.span([:secret_keeper, action], start_meta, fn ->
      {result, meta} = fun.()

      result =
        case result do
          {:error, {:partial, _, _}} = partial -> partial
          {:error, r} -> {:error, normalize(r)}
          other -> other
        end

      tag =
        case result do
          {:error, {:partial, _, r}} -> r
          {:error, r} -> r
          _ -> :ok
        end

      {result, Map.put(meta, :result, tag)}
    end)
  end
end
