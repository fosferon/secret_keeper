defmodule SecretKeeper.Value do
  @moduledoc """
  Holds a secret value (binary or map) so it cannot leak by accident.

  `inspect/1` always prints `#SecretKeeper.Value<redacted>`. `String.Chars` and
  `Jason.Encoder` are deliberately not implemented, so interpolation and JSON
  encoding raise `Protocol.UndefinedError`. The only way out is `reveal/1`.
  """

  @enforce_keys [:value]
  defstruct [:value]

  @opaque t :: %__MODULE__{value: binary() | map()}

  @spec wrap(binary() | map()) :: t()
  def wrap(value) when is_binary(value), do: %__MODULE__{value: value}
  def wrap(value) when is_map(value) and not is_struct(value), do: %__MODULE__{value: value}

  def wrap(_),
    do: raise(ArgumentError, "SecretKeeper.Value.wrap/1 accepts a binary or a plain map")

  @spec reveal(t()) :: binary() | map()
  def reveal(%__MODULE__{value: value}), do: value

  defimpl Inspect do
    def inspect(_value, _opts), do: "#SecretKeeper.Value<redacted>"
  end
end
