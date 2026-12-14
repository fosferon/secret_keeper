defmodule SecretKeeper.Store.EctoTest do
  use SecretKeeper.DataCase

  alias SecretKeeper.{Envelope, Secret, Store, TestKeys, Value}

  @opts [repo: TestRepo]

  defp sealed(name \\ "smtp", owner_id \\ "1") do
    s = %Secret{
      id: Ecto.UUID.generate(),
      owner_type: "site",
      owner_id: owner_id,
      name: name,
      secret_type: "password"
    }

    {:ok, sealed} = Envelope.seal(s, Value.wrap("pw"), TestKeys.config())
    sealed
  end

  defp cs(secret), do: Secret.changeset(secret, %{})

  test "insert, get and get_by_owner_name" do
    s = sealed()
    assert {:ok, ins} = Store.Ecto.insert(cs(s), @opts)
    assert ins.id == s.id
    assert {:ok, got} = Store.Ecto.get(s.id, @opts)
    assert got.ciphertext == s.ciphertext
    assert {:ok, by} = Store.Ecto.get_by_owner_name("site", "1", "smtp", @opts)
    assert by.id == s.id
  end

  test "missing rows are :not_found" do
    assert {:error, :not_found} = Store.Ecto.get(Ecto.UUID.generate(), @opts)
    assert {:error, :not_found} = Store.Ecto.get_by_owner_name("site", "1", "nope", @opts)
  end

  test "owner_id is looked up as text" do
    {:ok, _} = Store.Ecto.insert(cs(sealed("smtp", "42")), @opts)
    assert {:ok, _} = Store.Ecto.get_by_owner_name("site", 42, "smtp", @opts)
  end

  test "duplicate owner+name is :conflict and the first row is intact" do
    first = sealed()
    {:ok, _} = Store.Ecto.insert(cs(first), @opts)
    assert {:error, :conflict} = Store.Ecto.insert(cs(sealed()), @opts)
    assert {:ok, got} = Store.Ecto.get(first.id, @opts)
    assert got.ciphertext == first.ciphertext
  end

  test "invalid changeset returns the changeset" do
    bad = Secret.changeset(sealed(), %{name: "BAD NAME"})
    assert {:error, %Ecto.Changeset{}} = Store.Ecto.insert(bad, @opts)
  end

  test "update persists changes" do
    {:ok, ins} = Store.Ecto.insert(cs(sealed()), @opts)
    assert {:ok, up} = Store.Ecto.update(Secret.changeset(ins, %{metadata: %{"a" => 1}}), @opts)
    assert up.metadata == %{"a" => 1}
    assert {:ok, %{metadata: %{"a" => 1}}} = Store.Ecto.get(ins.id, @opts)
  end

  test "update to a taken name is :conflict" do
    {:ok, _} = Store.Ecto.insert(cs(sealed("a")), @opts)
    {:ok, b} = Store.Ecto.insert(cs(sealed("b")), @opts)
    assert {:error, :conflict} = Store.Ecto.update(Secret.changeset(b, %{name: "a"}), @opts)
  end

  test "delete removes the row; deleting again is :not_found" do
    {:ok, ins} = Store.Ecto.insert(cs(sealed()), @opts)
    assert {:ok, _} = Store.Ecto.delete(ins, @opts)
    assert {:error, :not_found} = Store.Ecto.get(ins.id, @opts)
    assert {:error, :not_found} = Store.Ecto.delete(ins, @opts)
  end

  test "touch increments use_count and sets last_used_at" do
    {:ok, ins} = Store.Ecto.insert(cs(sealed()), @opts)
    assert ins.use_count == 0
    assert {:ok, t1} = Store.Ecto.touch(ins, @opts)
    assert t1.use_count == 1
    assert %DateTime{} = t1.last_used_at
    assert {:ok, t2} = Store.Ecto.touch(t1, @opts)
    assert t2.use_count == 2
    assert {:ok, %{use_count: 2}} = Store.Ecto.get(ins.id, @opts)
  end

  test "touch of a vanished row is :not_found" do
    {:ok, ins} = Store.Ecto.insert(cs(sealed()), @opts)
    {:ok, _} = Store.Ecto.delete(ins, @opts)
    assert {:error, :not_found} = Store.Ecto.touch(ins, @opts)
  end

  test "list_by_key_id" do
    cfg = TestKeys.config(["k1", "k2"], "k2")
    {:ok, a} = Envelope.seal(%{sealed("a") | key_id: nil}, Value.wrap("x"), cfg)
    {:ok, _} = Store.Ecto.insert(cs(a), @opts)
    {:ok, _} = Store.Ecto.insert(cs(sealed("b")), @opts)
    assert {:ok, [only]} = Store.Ecto.list_by_key_id("k2", @opts)
    assert only.name == "a"
    assert only.ciphertext == nil and only.wrapped_dek == nil
    assert {:ok, []} = Store.Ecto.list_by_key_id("zzz", @opts)
  end

  test "transaction commits and rolls back" do
    assert {:ok, :v} = Store.Ecto.transaction(fn -> :v end, @opts)

    assert {:error, :boom} =
             Store.Ecto.transaction(fn -> TestRepo.rollback(:boom) end, @opts)
  end

  test "an explicit prefix is passed to the repo" do
    opts = [repo: TestRepo, prefix: "public"]
    {:ok, ins} = Store.Ecto.insert(cs(sealed()), opts)
    assert {:ok, _} = Store.Ecto.get(ins.id, opts)
    assert {:ok, _} = Store.Ecto.touch(ins, opts)
    assert {:ok, [_]} = Store.Ecto.list_by_key_id(ins.key_id, opts)
  end

  test ":repo is required" do
    assert_raise KeyError, fn -> Store.Ecto.get(Ecto.UUID.generate(), []) end
  end

  test "list_by_owner_type loads no crypto fields" do
    {:ok, _} = Store.Ecto.insert(cs(sealed()), @opts)
    assert {:ok, [row]} = Store.Ecto.list_by_owner_type("site", @opts)
    assert row.name == "smtp"

    for f <- [:ciphertext, :iv, :tag, :wrapped_dek, :dek_iv, :dek_tag],
        do: assert(Map.fetch!(row, f) == nil)
  end
end
