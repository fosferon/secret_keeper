# Changelog

## 0.1.0

First release.

- `ExSecrets.put/5`, `update/3`, `fetch/2`, `describe/2` (with `key_available`), `lookup/3`,
  `delete/2`, `orphans/3`, `rewrap/3` and `key_status/1` (health check).
- Envelope encryption: a per-secret DEK (AES-256-GCM) wrapped by a keyed KEK. The AAD is
  recomputed from the row on every decrypt.
- Key providers: `ExSecrets.KeyProvider.File` (keyring file, mode and type checked) and
  `ExSecrets.KeyProvider.Env` (dev and test only). Optional `current_key/1` callback.
- `mix ex_secrets.gen.key` provisions or extends a keyring. `mix ex_secrets.rewrap` rotates keys.
- Behaviours with defaults: `Store.Ecto`, `Policy.SystemOnly`, `AuditSink.Ecto`.
- Audit of every action: `create`, `update`, `fetch`, `fetch_failed`, `delete`, `denied`,
  `rewrap`, `rewrap_failed`. Telemetry spans on every call.
- `ExSecrets.Migration` for the `ex_secrets` and `ex_secrets_audit` tables, with prefix support.
- `ExSecrets.Ecto.Encrypted`, an inline encrypted Ecto field type.
- `ExSecrets.Value`, a holder that prints as redacted.
- Read-only adopters' formats: `Format.MobusV1` and `Format.CloakV1`.
