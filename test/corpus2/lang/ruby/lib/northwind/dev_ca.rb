# frozen_string_literal: true

require "fileutils"
require "openssl"
require "securerandom"

module Northwind
  # Issues a throwaway certificate authority and a localhost certificate so the
  # stack can run over HTTPS on a laptop (`bin/rails dev:certs`). Everything is
  # written to ~/.northwind/dev-ca, never into the repository. Re-running after
  # deleting that folder starts over with a new CA; trust it again afterwards.
  class DevCA
    CA_KEY_BITS = 4096
    LEAF_KEY_BITS = 2048
    DIGEST = "SHA256"
    LEAF_NAMES = %w[localhost northwind.test api.northwind.test].freeze

    attr_reader :dir

    def initialize(dir: File.join(Dir.home, ".northwind", "dev-ca"))
      @dir = dir
    end

    # Returns the path of the leaf certificate, creating everything if needed.
    def ensure!
      return path("localhost.crt") if File.exist?(path("localhost.crt"))

      FileUtils.mkdir_p(dir, mode: 0o700)
      ca_key, ca_cert = create_ca
      issue_leaf(ca_key, ca_cert)
      path("localhost.crt")
    end

    private

    def path(name)
      File.join(dir, name)
    end

    def create_ca
      key = OpenSSL::PKey::RSA.new(CA_KEY_BITS)
      name = OpenSSL::X509::Name.parse("/O=Northwind Dev/CN=Northwind Dev CA #{SecureRandom.hex(3)}")
      cert = base_cert(name, name, key, days: 3650)

      ext = OpenSSL::X509::ExtensionFactory.new(cert, cert)
      cert.add_extension(ext.create_extension("basicConstraints", "CA:TRUE,pathlen:0", true))
      cert.add_extension(ext.create_extension("keyUsage", "keyCertSign,cRLSign", true))
      cert.sign(key, OpenSSL::Digest.new(DIGEST))

      write(path("ca.key"), key.to_pem, 0o600)
      write(path("ca.crt"), cert.to_pem, 0o644)
      [key, cert]
    end

    def issue_leaf(ca_key, ca_cert)
      key = OpenSSL::PKey::RSA.new(LEAF_KEY_BITS)
      subject = OpenSSL::X509::Name.parse("/O=Northwind Dev/CN=localhost")
      cert = base_cert(subject, ca_cert.subject, key, days: 397)

      ext = OpenSSL::X509::ExtensionFactory.new(ca_cert, cert)
      san = LEAF_NAMES.map { |n| "DNS:#{n}" }.push("IP:127.0.0.1").join(",")
      cert.add_extension(ext.create_extension("basicConstraints", "CA:FALSE", true))
      cert.add_extension(ext.create_extension("keyUsage", "digitalSignature,keyEncipherment", true))
      cert.add_extension(ext.create_extension("extendedKeyUsage", "serverAuth", false))
      cert.add_extension(ext.create_extension("subjectAltName", san, false))
      cert.sign(ca_key, OpenSSL::Digest.new(DIGEST))

      write(path("localhost.key"), key.to_pem, 0o600)
      write(path("localhost.crt"), cert.to_pem, 0o644)
    end

    def base_cert(subject, issuer, key, days:)
      now = Time.now.utc
      OpenSSL::X509::Certificate.new.tap do |cert|
        cert.version = 2
        cert.serial = OpenSSL::BN.new(SecureRandom.hex(16), 16)
        cert.subject = subject
        cert.issuer = issuer
        cert.public_key = key
        cert.not_before = now - 60
        cert.not_after = now + (days * 86_400)
      end
    end

    def write(file, contents, mode)
      File.write(file, contents)
      File.chmod(mode, file)
    end
  end
end
