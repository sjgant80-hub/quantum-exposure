# frozen_string_literal: true

require "openssl"
require "base64"
require "json"

module PartnerFeeds
  # Opens the availability feeds that channel partners push to us.
  #
  # Each partner agreed a key with us at onboarding. The key length is part of that
  # agreement and is stored next to the key in credentials, so it is not fixed here.
  class FeedCipher
    class ChecksumMismatch < StandardError; end
    class Undecryptable < StandardError; end

    MODE = "gcm"

    def self.for(partner)
      creds = Rails.application.credentials.dig(:partner_feeds, partner.slug.to_sym) or
        raise KeyError, "no feed credentials for #{partner.slug}"

      new(
        key: Base64.strict_decode64(creds.fetch(:key)),
        key_bits: Integer(creds.fetch(:key_bits)),
        feed_id: partner.feed_id
      )
    end

    def initialize(key:, key_bits:, feed_id:)
      @key = key
      @feed_id = feed_id
      @cipher_name = "aes-#{key_bits}-#{MODE}"
    end

    # envelope: { "iv" => b64, "tag" => b64, "data" => b64, "sha512" => hex }
    def open(envelope)
      cipher = OpenSSL::Cipher.new(@cipher_name)
      cipher.decrypt
      cipher.key = @key
      cipher.iv = Base64.strict_decode64(envelope.fetch("iv"))
      cipher.auth_tag = Base64.strict_decode64(envelope.fetch("tag"))
      cipher.auth_data = @feed_id

      plain = cipher.update(Base64.strict_decode64(envelope.fetch("data"))) + cipher.final
      verify_checksum!(plain, envelope.fetch("sha512"))
      JSON.parse(plain)
    rescue OpenSSL::Cipher::CipherError => e
      Rails.logger.warn("[partner_feeds] #{@feed_id}: #{e.class}")
      raise Undecryptable, "feed #{@feed_id} could not be opened"
    end

    private

    # Partners also send a digest of the plaintext, so bugs in their own pipeline show up
    # here instead of as quietly wrong availability.
    def verify_checksum!(plain, expected_hex)
      actual = OpenSSL::Digest::SHA512.hexdigest(plain)
      return if ActiveSupport::SecurityUtils.secure_compare(actual, expected_hex.downcase)

      raise ChecksumMismatch, "feed #{@feed_id}: plaintext digest mismatch"
    end
  end
end
