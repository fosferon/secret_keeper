defmodule SecretKeeper.Format.MobusV1Test do
  use ExUnit.Case, async: true
  alias SecretKeeper.Format.MobusV1
  alias SecretKeeper.Value

  # Produced by the real MobusCore.Vault.Encryption; see test/support/fixture_gen/README.md.
  @fixture "test/fixtures/mobus_v1.json" |> File.read!() |> Jason.decode!()
  @master_key Base.decode64!(@fixture["master_key"])

  defp stored(record) do
    s = record["stored"]

    %{
      encrypted_payload: Base.decode64!(s["encrypted_payload"]),
      metadata: s["metadata"],
      wrapped_key: Base.decode64!(s["wrapped_key"]),
      key_part_metadata: s["key_part_metadata"]
    }
  end

  defp record(format), do: Enum.find(@fixture["records"], &(&1["description"] =~ format))

  defp flip(<<b, rest::binary>>), do: <<Bitwise.bxor(b, 1), rest::binary>>

  defp flip_b64(map, field),
    do: Map.update!(map, field, &(&1 |> Base.decode64!() |> flip() |> Base.encode64()))

  test "fixture has binary, map and list records" do
    assert length(@fixture["records"]) == 3
  end

  test "binary payload opens to its recorded plaintext" do
    r = record("binary payload")
    assert {:ok, %Value{} = v} = MobusV1.open(stored(r), @master_key)
    assert Value.reveal(v) == r["input"]["payload"]
  end

  test "map payload opens to the decoded map" do
    r = record("map payload")
    assert {:ok, v} = MobusV1.open(stored(r), @master_key)
    assert Value.reveal(v) == r["input"]["payload"]
    assert is_map(Value.reveal(v))
  end

  test "non-map JSON payload opens to its JSON text" do
    r = record("list payload")
    assert {:ok, v} = MobusV1.open(stored(r), @master_key)
    assert Jason.decode!(Value.reveal(v)) == r["input"]["payload"]
  end

  test "one flipped byte anywhere fails with :decryption_failed" do
    for r <- @fixture["records"] do
      s = stored(r)

      tampered = [
        %{s | encrypted_payload: flip(s.encrypted_payload)},
        %{s | wrapped_key: flip(s.wrapped_key)},
        %{s | metadata: flip_b64(s.metadata, "iv")},
        %{s | metadata: flip_b64(s.metadata, "auth_tag")},
        %{s | metadata: flip_b64(s.metadata, "aad")},
        %{s | key_part_metadata: flip_b64(s.key_part_metadata, "iv")},
        %{s | key_part_metadata: flip_b64(s.key_part_metadata, "auth_tag")},
        %{s | key_part_metadata: flip_b64(s.key_part_metadata, "aad")}
      ]

      for t <- tampered, do: assert({:error, :decryption_failed} = MobusV1.open(t, @master_key))
      assert {:error, :decryption_failed} = MobusV1.open(s, flip(@master_key))
    end
  end

  test "malformed input fails with :decryption_failed and never raises" do
    s = stored(record("map payload"))

    bad = [
      {s, <<0::248>>},
      {s, nil},
      {%{}, @master_key},
      {nil, @master_key},
      {"blob", @master_key},
      {%{s | encrypted_payload: nil}, @master_key},
      {%{s | metadata: nil}, @master_key},
      {%{s | metadata: Map.delete(s.metadata, "iv")}, @master_key},
      {%{s | metadata: Map.put(s.metadata, "iv", "not base64!")}, @master_key},
      {%{s | metadata: Map.put(s.metadata, "auth_tag", 42)}, @master_key},
      {%{s | key_part_metadata: %{}}, @master_key},
      {%{s | wrapped_key: <<>>}, @master_key}
    ]

    for {stored, key} <- bad,
        do: assert({:error, :decryption_failed} = MobusV1.open(stored, key))
  end

  test "a json payload_format on a non-JSON plaintext fails with :decryption_failed" do
    s = stored(record("binary payload"))
    s = %{s | metadata: Map.put(s.metadata, "payload_format", "json")}
    assert {:error, :decryption_failed} = MobusV1.open(s, @master_key)
  end
end
