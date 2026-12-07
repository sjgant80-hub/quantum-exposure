<?php

declare(strict_types=1);

namespace Larchmere\Forms\Licensing;

use Larchmere\Forms\Support\Log;

/**
 * Checks the licence key a site owner pastes into Settings > Licence.
 *
 * Licence format:  "<version>.<base64url payload>.<base64url signature>"
 *   v2  issued 2019-2023, signed by the old licence server's RSA key
 *   v3  issued since 2024, libsodium detached signature
 */
final class LicenseVerifier
{
    private const V2_DIGEST = OPENSSL_ALGO_SHA256;

    public function __construct(
        private readonly string $v2PublicKeyPem,
        private readonly string $v3PublicKey,
    ) {
    }

    /** Public keys ship inside the plugin zip under keys/. */
    public static function fromBundledKeys(string $dir): self
    {
        $pem = file_get_contents($dir . '/licence-v2.pub.pem');
        $v3 = file_get_contents($dir . '/licence-v3.pub');
        if ($pem === false || $v3 === false) {
            throw new \RuntimeException('Licence public keys are missing from the plugin package.');
        }
        return new self($pem, $v3);
    }

    public function verify(string $licence): LicenceResult
    {
        $parts = explode('.', trim($licence));
        if (count($parts) !== 3) {
            return LicenceResult::invalid('Licence key is not in the expected format.');
        }

        [$version, $payloadB64, $sigB64] = $parts;
        $payload = self::b64url($payloadB64);
        $signature = self::b64url($sigB64);
        if ($payload === null || $signature === null) {
            return LicenceResult::invalid('Licence key is damaged.');
        }

        $ok = match ($version) {
            'v2' => $this->checkV2($payload, $signature),
            'v3' => $this->checkV3($payload, $signature),
            default => false,
        };

        if (!$ok) {
            Log::notice('licence signature rejected', ['version' => $version]);
            return LicenceResult::invalid('This licence key could not be verified.');
        }

        return LicenceResult::fromPayload(json_decode($payload, true, 8, JSON_THROW_ON_ERROR));
    }

    private function checkV2(string $payload, string $signature): bool
    {
        $key = openssl_pkey_get_public($this->v2PublicKeyPem);
        if ($key === false) {
            Log::error('v2 licence key could not be parsed', ['openssl' => openssl_error_string()]);
            return false;
        }

        $details = openssl_pkey_get_details($key);
        if (($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            return false;
        }

        return openssl_verify($payload, $signature, $key, self::V2_DIGEST) === 1;
    }

    private function checkV3(string $payload, string $signature): bool
    {
        if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
            || strlen($this->v3PublicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return false;
        }

        return sodium_crypto_sign_verify_detached($signature, $payload, $this->v3PublicKey);
    }

    private static function b64url(string $s): ?string
    {
        $raw = base64_decode(strtr($s, '-_', '+/'), true);
        return $raw === false ? null : $raw;
    }
}
