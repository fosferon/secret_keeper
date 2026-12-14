defmodule SecretKeeper.ValueTest do
  use ExUnit.Case, async: true
  alias SecretKeeper.Value

  test "inspect never shows the value" do
    v = Value.wrap("hunter2")
    refute inspect(v) =~ "hunter2"
    assert inspect(v) == "#SecretKeeper.Value<redacted>"
    assert inspect(%{nested: [v]}) =~ "redacted"
    refute inspect(%{nested: [v]}) =~ "hunter2"
    assert Value.reveal(v) == "hunter2"
  end

  test "wraps maps" do
    v = Value.wrap(%{"password" => "pw"})
    refute inspect(v) =~ "pw"
    assert Value.reveal(v) == %{"password" => "pw"}
  end

  test "String.Chars and Jason.Encoder are not implemented" do
    v = Value.wrap("hunter2")
    assert_raise Protocol.UndefinedError, fn -> apply(String.Chars, :to_string, [v]) end
    assert_raise Protocol.UndefinedError, fn -> Jason.encode!(v) end
  end
end
