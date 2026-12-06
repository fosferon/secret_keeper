defmodule ExSecrets.Value do
  @moduledoc """
  Holds a secret value (binary or map) so it cannot leak by accident.

  `inspect/1` always prints `#ExSecrets.Value<redacted>`. `String.Chars` and
  `Jason.Encoder` are deliberately not implemented, so interpolation and JSON
  encoding raise `Protocol.UndefinedError`. The only way out is `reveal/1`.
  """

  @enforce_keys [:value]
  defstruct [:value]

  @opaque t :: %__MODULE__{value: binary() | map()}

  @spec wrap(binary() | map()) :: t()
  def wrap(value) when is_binary(value) or is_map(value), do: %__MODULE__{value: value}

  @spec reveal(t()) :: binary() | map()
  def reveal(%__MODULE__{value: value}), do: value

  defimpl Inspect do
    def inspect(_value, _opts), do: "#ExSecrets.Value<redacted>"
  end
end
