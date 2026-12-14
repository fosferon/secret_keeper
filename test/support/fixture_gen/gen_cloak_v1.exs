# Generates test/fixtures/cloak_v1.json for secret_keeper from the REAL
# Lt.Vault (Cloak 1.1.4) and Lt.Encrypted.String / Lt.Encrypted.Map
# (compiled beams in that application's _build/test). Throwaway keys only: the
# CLOAK_KEY / CLOAK_KEY_V1 variables are overwritten in-process with keys
# generated here before Lt.Vault starts, so no real key is ever read.
# Run from the application root; exact command in README.md next to this file.

[out] = System.argv()

gcm_key = :crypto.strong_rand_bytes(32)
ctr_key = :crypto.strong_rand_bytes(32)
System.put_env("CLOAK_KEY", Base.encode64(gcm_key))
System.put_env("CLOAK_KEY_V1", Base.encode64(ctr_key))
System.put_env("MIX_ENV", "test")

{:ok, _} = Application.ensure_all_started(:crypto)
{:ok, _} = Application.ensure_all_started(:logger)
{:ok, _pid} = Lt.Vault.start_link()

string_plain = "fixture-oauth-token-é✓"
map_plain = %{"username" => "fixture-user", "password" => "fixture-pass", "port" => 587}

{:ok, string_blob} = Lt.Encrypted.String.dump(string_plain)
{:ok, map_blob} = Lt.Encrypted.Map.dump(map_plain)
ctr_plain = "legacy-ctr-value"
ctr_blob = Lt.Vault.encrypt!(ctr_plain, :retired)

# Round-trip through the real loaders / vault.
{:ok, ^string_plain} = Lt.Encrypted.String.load(string_blob)
{:ok, ^map_plain} = Lt.Encrypted.Map.load(map_blob)
^ctr_plain = Lt.Vault.decrypt!(ctr_blob)

{:ok, map_json} = Jason.encode(map_plain)

rec = fn desc, source, blob, plaintext ->
  %{
    "description" => desc,
    "source" => source,
    "blob" => Base.encode64(blob),
    "plaintext" => Base.encode64(plaintext)
  }
end

doc = %{
  "warning" =>
    "TEST-ONLY. Keys are throwaway keys generated for this fixture; they protect nothing real.",
  "generator" => "Cloak 1.1.4 application vault, MIX_ENV=test beams",
  "keys" => %{
    "AES.GCM.V1" => %{"cipher" => "aes_gcm", "key" => Base.encode64(gcm_key)},
    "AES.CTR.V1" => %{"cipher" => "aes_ctr", "key" => Base.encode64(ctr_key)}
  },
  "records" => [
    rec.(
      "Lt.Encrypted.String (AES.GCM.V1)",
      "Lt.Encrypted.String.dump/1",
      string_blob,
      string_plain
    ),
    rec.(
      "Lt.Encrypted.Map (AES.GCM.V1, JSON text)",
      "Lt.Encrypted.Map.dump/1",
      map_blob,
      map_json
    ),
    rec.(
      "legacy retired cipher (AES.CTR.V1)",
      "Lt.Vault.encrypt!(value, :retired)",
      ctr_blob,
      ctr_plain
    )
  ]
}

File.write!(out, Jason.encode!(doc, pretty: true) <> "\n")
IO.puts("wrote 3 records to #{out}")
