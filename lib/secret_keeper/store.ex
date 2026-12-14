defmodule SecretKeeper.Store do
  @moduledoc """
  Persistence behaviour for secrets. Every callback takes `opts` last, carrying `:repo`
  (required by the default implementation) and an optional `:prefix`.
  """
  alias SecretKeeper.Secret

  @type opts :: keyword
  @type error :: :not_found | :conflict | Ecto.Changeset.t()

  @callback get(id :: String.t(), opts) :: {:ok, Secret.t()} | {:error, :not_found}
  @doc "Loads the row locking it for update. Must be called inside `transaction/2`."
  @callback get_for_update(id :: String.t(), opts) :: {:ok, Secret.t()} | {:error, :not_found}
  @callback list_by_owner_type(owner_type :: String.t(), opts) :: {:ok, [Secret.t()]}
  @callback get_by_owner_name(
              owner_type :: String.t(),
              owner_id :: term,
              name :: String.t(),
              opts
            ) ::
              {:ok, Secret.t()} | {:error, :not_found}
  @callback insert(Ecto.Changeset.t(), opts) :: {:ok, Secret.t()} | {:error, error}
  @callback update(Ecto.Changeset.t(), opts) :: {:ok, Secret.t()} | {:error, error}
  @callback delete(Secret.t(), opts) :: {:ok, Secret.t()} | {:error, :not_found}
  @doc "Increments `use_count` and sets `last_used_at`."
  @callback touch(Secret.t(), opts) :: {:ok, Secret.t()} | {:error, :not_found}
  @callback list_by_key_id(key_id :: String.t(), opts) :: {:ok, [Secret.t()]}
  @callback transaction((-> result), opts) :: {:ok, result} | {:error, term} when result: term
end
