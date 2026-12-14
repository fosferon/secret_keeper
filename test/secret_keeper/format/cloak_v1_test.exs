defmodule SecretKeeper.Format.CloakV1Test do
  use ExUnit.Case, async: true
  alias SecretKeeper.Format.CloakV1

  # Produced by the real Lt.Vault / Cloak 1.1.4; see test/support/fixture_gen/README.md.
  @fixture "test/fixtures/cloak_v1.json" |> File.read!() |> Jason.decode!()
  @keys Map.new(@fixture["keys"], fn {tag, %{"cipher" => c, "key" => k}} ->
          {tag, {String.to_existing_atom(c), Base.decode64!(k)}}
        end)

  defp record(desc), do: Enum.find(@fixture["records"], &(&1["description"] =~ desc))
  defp blob(r), do: Base.decode64!(r["blob"])
  defp plain(r), do: Base.decode64!(r["plaintext"])

  defp flip_at(bin, i) do
    <<pre::binary-size(i), b, post::binary>> = bin
    <<pre::binary, Bitwise.bxor(b, 1), post::binary>>
  end

  test "every fixture opens to its recorded plaintext" do
    assert length(@fixture["records"]) == 3

    for r <- @fixture["records"],
        do: assert({:ok, plain(r)} == CloakV1.open(blob(r), @keys))
  end

  test "Lt.Encrypted.Map values come back as JSON text" do
    r = record("Lt.Encrypted.Map")
    assert {:ok, json} = CloakV1.open(blob(r), @keys)
    assert %{"username" => "fixture-user"} = Jason.decode!(json)
  end

  test "one flipped byte in a GCM blob fails with :decryption_failed" do
    for desc <- ["Lt.Encrypted.String", "Lt.Encrypted.Map"] do
      b = blob(record(desc))

      for i <- 0..(byte_size(b) - 1),
          do: assert({:error, :decryption_failed} = CloakV1.open(flip_at(b, i), @keys))
    end
  end

  test "a flipped byte in a CTR blob's header fails; in its body it is not detected" do
    r = record("AES.CTR.V1")
    b = blob(r)
    # 12-byte header: <<1, 10, "AES.CTR.V1">>
    for i <- 0..11, do: assert({:error, :decryption_failed} = CloakV1.open(flip_at(b, i), @keys))
    assert {:ok, garbled} = CloakV1.open(flip_at(b, byte_size(b) - 1), @keys)
    assert garbled != plain(r)
  end

  test "wrong key or unknown tag fails with :decryption_failed" do
    r = record("Lt.Encrypted.String")
    wrong = Map.put(@keys, "AES.GCM.V1", {:aes_gcm, :crypto.strong_rand_bytes(32)})
    assert {:error, :decryption_failed} = CloakV1.open(blob(r), wrong)
    assert {:error, :decryption_failed} = CloakV1.open(blob(r), Map.delete(@keys, "AES.GCM.V1"))
    # Right tag, wrong cipher kind.
    ctr = Map.put(@keys, "AES.GCM.V1", {:aes_ctr, elem(@keys["AES.GCM.V1"], 1)})
    assert {:ok, other} = CloakV1.open(blob(r), ctr)
    assert other != plain(r)
  end

  test "malformed input fails with :decryption_failed and never raises" do
    b = blob(record("Lt.Encrypted.String"))
    <<header::binary-size(12), _::binary>> = b

    bad = [
      {<<>>, @keys},
      {<<1>>, @keys},
      {<<1, 10, "AES.GC">>, @keys},
      {header, @keys},
      {header <> <<0::size(31)-unit(8)>>, @keys},
      {<<2>> <> binary_part(b, 1, byte_size(b) - 1), @keys},
      {<<1, 200>> <> binary_part(b, 2, byte_size(b) - 2), @keys},
      {nil, @keys},
      {b, nil},
      {b, %{"AES.GCM.V1" => {:aes_gcm, <<0::248>>}}},
      {b, %{"AES.GCM.V1" => {:rot13, :crypto.strong_rand_bytes(32)}}},
      {b, %{"AES.GCM.V1" => :nope}}
    ]

    for {blob, keys} <- bad, do: assert({:error, :decryption_failed} = CloakV1.open(blob, keys))
  end
end
