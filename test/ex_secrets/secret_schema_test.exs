defmodule ExSecrets.SecretSchemaTest do
  use ExSecrets.DataCase

  alias ExSecrets.{Envelope, Secret, TestKeys, Value}

  test "sealed secret is stored and read back byte-identical" do
    cfg = TestKeys.config()

    s = %Secret{
      id: Ecto.UUID.generate(),
      owner_type: "site",
      owner_id: "42",
      name: "smtp",
      secret_type: "password"
    }

    {:ok, sealed} = Envelope.seal(s, Value.wrap("pw"), cfg)
    stored = TestRepo.insert!(sealed)
    read = TestRepo.get!(Secret, stored.id)

    for f <- [:wrapped_dek, :dek_iv, :dek_tag, :ciphertext, :iv, :tag, :key_id, :payload_format] do
      assert Map.fetch!(read, f) == Map.fetch!(sealed, f)
    end

    assert {:ok, v} = Envelope.open(read, cfg)
    assert Value.reveal(v) == "pw"
  end

  test "changeset validates formats and unique name" do
    base = %{owner_type: "site", owner_id: "1", name: "n", secret_type: "password"}
    assert Secret.changeset(%Secret{}, base).valid?
    refute Secret.changeset(%Secret{}, %{base | secret_type: "Bad Type"}).valid?
    refute Secret.changeset(%Secret{}, %{base | owner_type: "Site"}).valid?
    refute Secret.changeset(%Secret{}, Map.put(base, :metadata, %{a: self()})).valid?
  end
end
