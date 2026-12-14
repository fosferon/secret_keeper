# Changelog

## 0.2.0

First release on Hex, under a new name.

- Renamed from `ExSecrets` to `SecretKeeper`: app `:secret_keeper`, modules `SecretKeeper.*`,
  mix tasks `secret_keeper.*`, tables `secret_keeper` and `secret_keeper_audit`. The Hex name
  `ex_secrets` belongs to an unrelated package.
- Ciphertexts are unchanged. The AAD tags (`exsecrets:v2:…`, `exsecrets:inline:v2`) keep their
  original spelling because they are bound into every ciphertext, so secrets written by 0.1.0
  decrypt as before once the tables are renamed.

## 0.1.0

First release.

- `SecretKeeper.put/5`, `update/3`, `fetch/2`, `describe/2` (with `key_available`), `lookup/3`,
  `delete/2`, `orphans/3`, `rewrap/3` and `key_status/1` (health check).
- Envelope encryption: a per-secret DEK (AES-256-GCM) wrapped by a keyed KEK. The AAD is
  recomputed from the row on every decrypt.
- Key providers: `SecretKeeper.KeyProvider.File` (keyring file, mode and type checked) and
  `SecretKeeper.KeyProvider.Env` (dev and test only). Optional `current_key/1` callback.
- `mix secret_keeper.gen.key` provisions or extends a keyring. `mix secret_keeper.rewrap` rotates keys.
- Behaviours with defaults: `Store.Ecto`, `Policy.SystemOnly`, `AuditSink.Ecto`.
- Audit of every action: `create`, `update`, `fetch`, `fetch_failed`, `delete`, `denied`,
  `rewrap`, `rewrap_failed`. Telemetry spans on every call.
- `SecretKeeper.Migration` for the `secret_keeper` and `secret_keeper_audit` tables, with prefix support.
- `SecretKeeper.Ecto.Encrypted`, an inline encrypted Ecto field type.
- `SecretKeeper.Value`, a holder that prints as redacted.
- Read-only adopters' formats: `Format.MobusV1` and `Format.CloakV1`.
