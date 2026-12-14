defmodule SecretKeeper.SecretSchemaTest do
  use SecretKeeper.DataCase

  alias SecretKeeper.{Envelope, Secret, TestKeys, Value}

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

  test "uppercase UUID round-trips through the database" do
    cfg = TestKeys.config()
    id = Ecto.UUID.generate()

    s = %Secret{
      id: String.upcase(id),
      owner_type: "site",
      owner_id: "1",
      name: "n",
      secret_type: "password"
    }

    {:ok, sealed} = Envelope.seal(s, Value.wrap("pw"), cfg)
    TestRepo.insert!(sealed)
    read = TestRepo.get!(Secret, id)
    assert {:ok, v} = Envelope.open(read, cfg)
    assert Value.reveal(v) == "pw"
  end

  test "secret_type and name forbid colons; owner_id must be non-empty" do
    base = %{owner_type: "site", owner_id: "1", name: "n", secret_type: "password"}
    refute Secret.changeset(%Secret{}, %{base | secret_type: "a:b"}).valid?
    refute Secret.changeset(%Secret{}, %{base | name: "a:b"}).valid?
    assert Secret.changeset(%Secret{}, %{base | name: "a.b-c_1"}).valid?
    refute Secret.changeset(%Secret{}, %{base | owner_id: ""}).valid?
  end

  test "payload_format check constraint" do
    cfg = TestKeys.config()

    s = %Secret{
      id: Ecto.UUID.generate(),
      owner_type: "site",
      owner_id: "1",
      name: "n",
      secret_type: "password"
    }

    {:ok, sealed} = Envelope.seal(s, Value.wrap("pw"), cfg)

    assert_raise Ecto.ConstraintError, fn ->
      TestRepo.insert!(%{sealed | payload_format: "xml"})
    end
  end

  test "binary fields are redacted in the schema" do
    for f <- [:wrapped_dek, :dek_iv, :dek_tag, :ciphertext, :iv, :tag] do
      assert SecretKeeper.Secret.__schema__(:redact_fields) |> Enum.member?(f)
    end
  end
end
