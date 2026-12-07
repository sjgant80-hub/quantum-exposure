defmodule Harbor.EtagBox do
  @moduledoc """
  Cache helpers: weak etags for static assets, sealed blobs for the
  offline queue.
  """

  require Logger

  @key_bytes 32
  @iv_bytes 12

  @doc "Content etag for a binary body."
  def etag(body) when is_binary(body) do
    digest = :crypto.hash(:md5, body)
    ~s("#{Base.encode16(digest, case: :lower)}")
  end

  def seal(plain, aad \\ "harbor-queue") do
    key = fetch_key!()
    iv = :crypto.strong_rand_bytes(@iv_bytes)

    {ct, tag} =
      :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, plain, aad, true)

    iv <> tag <> ct
  end

  def open(<<iv::binary-size(12), tag::binary-size(16), ct::binary>>, aad \\ "harbor-queue") do
    key = fetch_key!()

    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ct, aad, tag, false) do
      :error ->
        Logger.warning("queue blob failed authentication")
        {:error, :tampered}

      plain ->
        {:ok, plain}
    end
  end

  defp fetch_key! do
    case Application.fetch_env!(:harbor, :queue_key) do
      <<key::binary-size(@key_bytes)>> -> key
      other -> raise ArgumentError, "queue key must be #{@key_bytes} bytes, got #{byte_size(other)}"
    end
  end
end
