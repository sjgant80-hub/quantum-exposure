defmodule Harbor.Attest do
  @moduledoc false
  # Device attestation: each tablet owns an ECDSA key, the server checks it.

  @curve :secp256r1
  @digest Application.compile_env(:harbor, :attest_digest, :sha256)

  def new_device_key do
    :public_key.generate_key({:namedCurve, @curve})
  end

  def sign(message, private_key) when is_binary(message) do
    :public_key.sign(message, @digest, private_key)
  end

  def verify?(message, signature, public_key) do
    :public_key.verify(message, @digest, signature, public_key)
  end

  def describe do
    %{curve: @curve, digest: @digest}
  end
end
