defmodule SecretKeeper.Policy.SystemOnlyTest do
  use ExUnit.Case, async: true

  alias SecretKeeper.Policy.SystemOnly

  test "allows :system for every action" do
    for a <- [:put, :update, :fetch, :describe, :delete, :rewrap] do
      assert :ok = SystemOnly.authorize(:system, a, %{})
    end
  end

  test "refuses everyone else" do
    assert {:error, :unauthorized} = SystemOnly.authorize({"user", 1}, :fetch, %{})
    assert {:error, :unauthorized} = SystemOnly.authorize(nil, :fetch, %{})
    assert {:error, :unauthorized} = SystemOnly.authorize("system", :fetch, %{})
  end
end
