# SecretKeeper

Encrypted-at-rest secrets for Elixir and Postgres. A secret is stored once, encrypted, and
referenced by id. Every use is audited. Keys rotate without touching the stored ciphertext.

- Per-secret data key (DEK), AES-256-GCM, 12-byte random IV, 16-byte tag.
- The DEK is wrapped by a master key (KEK) named by `key_id`, from a key provider you configure.
- The AAD is recomputed from the row's identity on every decrypt. It is never stored.
- No secret value, key or plaintext appears in a log line, error, `inspect` output, telemetry
  metadata or audit row.
- Errors are `{:error, atom}`: `:not_found`, `:decryption_failed`, `:key_unavailable`,
  `:unauthorized`, `:invalid`, `:conflict`.

Version 0.1.0. Requires Elixir 1.15 or later and PostgreSQL.

## Install

Add `secret_keeper` to your dependencies:

```elixir
def deps do
  [
    {:secret_keeper, "~> 0.1"}
  ]
end
```

## Configure

```elixir
# config/config.exs
config :secret_keeper,
  repo: MyApp.Repo,
  prefix: nil,
  key_provider: {SecretKeeper.KeyProvider.File, path: "/etc/myapp/secrets.keyring"},
  policy: SecretKeeper.Policy.SystemOnly,
  audit_sink: SecretKeeper.AuditSink.Ecto,
  store: SecretKeeper.Store.Ecto
```

Only `:repo` and `:key_provider` need a value. The rest show the defaults. Every key can be
overridden per call in `opts`.

`SecretKeeper.Policy.SystemOnly` allows the `:system` actor and refuses everyone else. Pass
`actor: something` in `opts` to act as another actor. Plug in your own `SecretKeeper.Policy` to
allow more.

For development and tests, `SecretKeeper.KeyProvider.Env` reads the keyring text from the
`SECRET_KEEPER_KEYS` environment variable. Do not use it in production.

## Provision a key

```
mix secret_keeper.gen.key /etc/myapp/secrets.keyring
```

This creates the keyring file with mode 0600 and prints the new key id. It never prints key
material. The first key in a new file is the current key. A missing parent directory is
created with mode 0700; an existing directory is left as it is.

The keyring file is plain text:

```
current k1a2b3c4d
key k1a2b3c4d <base64 of 32 bytes>
```

To add a key later, run the same command again. A new key becomes current only with
`--make-current`. Use `--id` to pick the id (`[a-z0-9][a-z0-9_-]{0,31}`).

```
mix secret_keeper.gen.key /etc/myapp/secrets.keyring --id 2027a --make-current
```

If a run is interrupted it can leave `<path>.lock` behind, and later runs refuse to start.
Check that no other `secret_keeper.gen.key` run is active, then remove the lock file.

### File ownership

The keyring file must be owned by the OS user the application runs as, with mode 0600. The
File provider refuses a file with any group or other bit, so "owned by root, readable by the
service user" cannot work: the service user can only read it as the owner.

`gen.key` writes a new file every time (temp file, then rename), even when it adds a key to
an existing keyring. The result is owned by whoever ran the command. Run under `sudo`, that
is root, and the application then fails with `:key_unavailable`. After every `gen.key` run,
hand the file (and a directory it created) to the service user:

```
sudo chown myapp:myapp /etc/myapp /etc/myapp/secrets.keyring
sudo chmod 0700 /etc/myapp
sudo chmod 0600 /etc/myapp/secrets.keyring
```

The provider checks the file's type and mode, not its owner.

### In a release

The mix tasks need Mix, which a release does not include. Two options for `gen.key`:

- Run `mix secret_keeper.gen.key` from a checkout on the server (any checkout of the host app or
  of `secret_keeper` itself, with Elixir installed; the task needs no database), pointing at the
  server path, then fix ownership as above.
- Or write the keyring from the release with `SecretKeeper.KeyringFile`. This has no lock and no
  duplicate-id check of its own, so run it once and check the id is new:

  ```
  # a new keyring
  bin/myapp eval '
  id = "k2026a"
  :ok = SecretKeeper.KeyringFile.write("/etc/myapp/secrets.keyring",
    %{current: id, keys: %{id => SecretKeeper.Cipher.random_key()}})
  IO.puts(id)'

  # add a key to an existing keyring and make it current
  bin/myapp eval '
  path = "/etc/myapp/secrets.keyring"
  id = "2027a"
  {:ok, ring} = SecretKeeper.KeyringFile.read(path)
  false = Map.has_key?(ring.keys, id)
  :ok = SecretKeeper.KeyringFile.write(path,
    %{current: id, keys: Map.put(ring.keys, id, SecretKeeper.Cipher.random_key())})
  IO.puts(id)'
  ```

  `KeyringFile.write/2` writes mode 0600 via a temp file and rename. Unlike the task, it
  creates a missing directory with the default mode, so create the directory 0700 first. Fix
  ownership afterwards as above.

## Create the tables

Call `SecretKeeper.Migration.up/1` from a host migration. It is safe to run twice.

```elixir
defmodule MyApp.Repo.Migrations.AddSecretKeeper do
  use Ecto.Migration

  def up, do: SecretKeeper.Migration.up()
  def down, do: SecretKeeper.Migration.down()
end
```

For a tenant schema, pass `prefix: "tenant_schema"` to `up/1` and `down/1`, and set
`config :secret_keeper, prefix: "tenant_schema"`.

This creates `secret_keeper` and `secret_keeper_audit`. There is no foreign key to any host table.

## Use

Owners are `{owner_type, owner_id}`. The owner id is stored as text.

```elixir
# put: returns the secret id. Value is a binary or a plain map.
{:ok, id} = SecretKeeper.put({"site", 3}, "smtp", "password", "hunter2")
{:ok, api_id} = SecretKeeper.put({"site", 3}, "api", "token", %{"key" => "abc"}, metadata: %{"label" => "main"})

# a second put with the same owner and name
{:error, :conflict} = SecretKeeper.put({"site", 3}, "smtp", "password", "other")

# fetch: returns an SecretKeeper.Value. It prints as #SecretKeeper.Value<redacted>.
{:ok, value} = SecretKeeper.fetch(id)
"hunter2" = SecretKeeper.Value.reveal(value)

# update: new DEK and new IVs, in one locking transaction
{:ok, ^id} = SecretKeeper.update(id, "correct horse")

# describe: metadata only, never the value or any crypto field.
# key_available says whether the row's key is in the keyring (nothing is decrypted).
{:ok, %{owner_type: "site", name: "smtp", use_count: 1, key_available: true}} =
  SecretKeeper.describe(id)

# lookup: the id of a secret by owner and name (policed like describe)
{:ok, ^id} = SecretKeeper.lookup({"site", 3}, "smtp")

# key_status: for a health check. :ok when the current key can be read.
:ok = SecretKeeper.key_status()

# orphans: secrets of an owner type whose owner id is not in the list you pass.
# Maintenance only. It applies no policy and deletes nothing.
{:ok, orphans} = SecretKeeper.orphans("site", [1, 2])

# delete
:ok = SecretKeeper.delete(id)
```

Secrets are not deleted when their owner is. List orphans, check them, then delete.

`fetch` touches `last_used_at` and `use_count` on a best-effort basis. A failing touch never
fails the fetch. A fetch that fails with `:decryption_failed` or `:key_unavailable` logs a
warning with the secret id and the reason.

`key_status/1` and `describe/2`'s `key_available` decrypt nothing and write no audit row.
While no `:key_provider` is configured, every call that needs a key (`put`, `update`,
`fetch`, `describe`, `rewrap`, `key_status`) logs a warning.

Map values are stored as JSON, so they come back with string keys, and values that are not
JSON types come back converted: atoms and dates become strings. A map that cannot be
encoded (a tuple key or value, for example) is `{:error, :invalid}`.

```elixir
{:ok, id} = SecretKeeper.put({"site", 3}, "imap", "login", %{user: "a", since: ~D[2026-01-01]})
{:ok, v} = SecretKeeper.fetch(id)
%{"user" => "a", "since" => "2026-01-01"} = SecretKeeper.Value.reveal(v)
```

Every function returns `{:error, :invalid}` when `opts` is not a list.

## Rotate a key

Rotation re-wraps each secret's DEK under a new key. The payload `ciphertext`, `iv` and `tag`
stay byte-identical.

1. Add a new key and make it current:

   ```
   mix secret_keeper.gen.key /etc/myapp/secrets.keyring --id 2027a --make-current
   ```

2. Deploy so every node reads the keyring with both keys. New writes now use `2027a`.
3. Re-wrap the old rows:

   ```
   mix secret_keeper.rewrap k1a2b3c4d 2027a
   ```

   It prints the number of secrets re-wrapped. It exits non-zero on any error. A partial
   failure reports how many rows were already done. Run it again to resume.
4. Check that no row still uses the old key:

   ```sql
   SELECT count(*) FROM secret_keeper WHERE key_id = 'k1a2b3c4d';
   ```

5. Only then remove the old key from the keyring. A secret whose key is gone fails with
   `:key_unavailable`.

From code, the same operation is `SecretKeeper.rewrap("k1a2b3c4d", "2027a")`. It returns
`{:ok, count}` or `{:error, {:partial, done_count, reason}}`. It is the only call whose error
is not a bare atom.

In a release there is no `mix secret_keeper.rewrap`. On a running node:

```
bin/myapp rpc 'IO.inspect(SecretKeeper.rewrap("k1a2b3c4d", "2027a", []))'
```

Without a running node, start only the repo (as the Ecto release-migration pattern does):

```
bin/myapp eval '
Application.load(:myapp)
Application.load(:secret_keeper)
Ecto.Migrator.with_repo(MyApp.Repo, fn _repo ->
  IO.inspect(SecretKeeper.rewrap("k1a2b3c4d", "2027a", []))
end)'
```

## Audit

Every action writes a row to `secret_keeper_audit`: secret id, owner, action, actor and reason.
Actions:

- `create`
- `update`
- `fetch`
- `fetch_failed` (reason is the error atom)
- `delete`
- `denied` (reason is the attempted action)
- `rewrap`
- `rewrap_failed` (reason is the error atom)

An unauthorized `fetch` writes `fetch_failed` with reason `unauthorized`. `lookup` is policed
as `describe` before the table is read, so a denied actor gets `:unauthorized` whether or
not the secret exists; it writes `denied` with reason `lookup` and no secret id.

Each action also runs inside `:telemetry.span([:secret_keeper, action], ...)`. The metadata is
limited to `secret_id`, `owner_type`, `action` and `result`.

## Inline encrypted fields

For a single column you own, use the Ecto type. The column must be `bytea`.

```elixir
field :token, SecretKeeper.Ecto.Encrypted, aad: "myapp:accounts:token"
field :settings, SecretKeeper.Ecto.Encrypted, format: :json, aad: "myapp:accounts:settings"
```

Loaded values are `SecretKeeper.Value` structs. A raw binary (or a plain map for `format: :json`)
is encrypted too, so `%Account{token: "x"}`, `Ecto.Changeset.change/2` and `insert_all` store
ciphertext. A value of the wrong shape, or a write while the current key is unavailable,
raises `ArgumentError` with the fixed message
`"SecretKeeper.Ecto.Encrypted: cannot dump value (redacted)"`, never the value. See the
`SecretKeeper.Ecto.Encrypted` docs.

## Security notes / known limits

Read these before storing a real credential.

- The keyring directory must be owner-only. The File provider checks the file's mode and type
  (a regular file, no group or other bits). It does not check the directory. An attacker who can
  write the directory can race the provider between its `lstat` and its read.
- The File provider re-reads the keyring on every call. A refusal is logged on every call, so
  a bad keyring is noisy.
- Audit rows are written in the caller's transaction. If the caller rolls back, the audit row
  is lost. A failed audit insert never fails the caller.
- `name` and `payload_format` are not authenticated. An attacker with SQL write access can swap
  the names of two secrets that share an owner, and the swapped secrets still decrypt.
- The inline Ecto type has no row identity in its AAD. A blob can be copied between rows, or
  between columns with the same `:aad`. Use a distinct `:aad` per column.
- `:not_found` is answered before the policy check. Secret ids are random UUIDs, and this is
  accepted.
- `SecretKeeper.Format.CloakV1` with the `AES.CTR.V1` tag has no integrity check. A tampered blob
  decrypts to garbage instead of failing. Use it only to migrate legacy data.
- `SecretKeeper.Format.MobusV1` returns a JSON payload that is not an object (a list) as JSON text.
- `SecretKeeper.Value` redacts `inspect/1` only through its `Inspect` implementation.
  `inspect(value, structs: false)` and `Map.from_struct(value)` bypass it and show the value.
- Never put the keyring file beside DB backups. Whoever holds both holds every secret.
- Never share a key between staging and production.
- Keep an offline copy of every key. Lose a key and every secret under it is gone.
- Do a restore drill before storing a real credential: restore a backup into a scratch
  database, restore the keyring from the offline copy, and fetch a secret.

## License

MIT. See `LICENSE`.
