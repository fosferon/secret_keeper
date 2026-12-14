# Generates test/fixtures/mobus_v1.json for ex_secrets from the REAL
# MobusCore.Vault.Encryption (compiled beams in the MOBuS umbrella's _build/test).
# Uses a throwaway master key generated here; never reads any real key.
#
# Run from the MOBuS umbrella root (so its .tool-versions OTP matches the beams); exact
# command in README.md next to this file.

defmodule FixtureGen.KeyProvider do
  def fetch_tenant_master_key(_tenant_id), do: {:ok, :persistent_term.get(:fixture_master_key)}
end

[out] = System.argv()

alias MobusCore.Vault.{Encryption, KeyPart, Secret}

master_key = :crypto.strong_rand_bytes(32)
:persistent_term.put(:fixture_master_key, master_key)

tenant_id = "tenant-fixture"
user_id = "00000000-0000-0000-0000-000000000001"

cases = [
  {"binary payload", "smtp.fixture", "comms.account.smtp", "s3cr3t-binary-payload"},
  {"map payload (json)", "imap.fixture", "comms.account.imap",
   %{"username" => "fixture-user", "password" => "fixture-pass", "port" => 993}},
  {"list payload (json, non-map)", "list.fixture", "fixture.list", ["a", "b", 3]}
]

records =
  for {desc, name, type, payload} <- cases do
    {:ok, res} =
      Encryption.encrypt_payload(
        %{
          tenant_id: tenant_id,
          user_id: user_id,
          name: name,
          secret_type: type,
          payload: payload
        },
        key_provider: FixtureGen.KeyProvider
      )

    [part] = res.key_parts
    "tenant_master" = part.key_type

    # Round-trip through the real decrypt_secret to prove the record is valid.
    secret = %Secret{
      encrypted_payload: res.encrypted_payload,
      metadata: res.metadata,
      requires_passphrase: false,
      key_parts: [struct(KeyPart, Map.take(part, [:key_type, :wrapped_key, :metadata, :user_id]))]
    }

    {:ok, decoded} =
      Encryption.decrypt_secret(secret,
        key_provider: FixtureGen.KeyProvider,
        tenant_id: tenant_id
      )

    ^decoded = payload

    %{
      "description" => desc,
      "input" => %{
        "tenant_id" => tenant_id,
        "user_id" => user_id,
        "name" => name,
        "secret_type" => type,
        "payload" => payload
      },
      "stored" => %{
        "encrypted_payload" => Base.encode64(res.encrypted_payload),
        "metadata" => res.metadata,
        "wrapped_key" => Base.encode64(part.wrapped_key),
        "key_part_metadata" => part.metadata
      },
      "expected_payload_format" => res.metadata["payload_format"]
    }
  end

doc = %{
  "warning" =>
    "TEST-ONLY. master_key is a throwaway key generated for this fixture; it protects nothing real.",
  "generator" =>
    "MobusCore.Vault.Encryption.encrypt_payload/2 (MOBuS, MIX_ENV=test beams)",
  "master_key" => Base.encode64(master_key),
  "records" => records
}

File.write!(out, Jason.encode!(doc, pretty: true) <> "\n")
IO.puts("wrote #{length(records)} records to #{out}")
