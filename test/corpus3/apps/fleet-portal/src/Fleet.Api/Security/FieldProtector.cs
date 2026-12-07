using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace Fleet.Api.Security;

public sealed class FieldProtectionOptions
{
    /// <summary>Base64. Loaded from the key vault at startup.</summary>
    public string EncryptionKey { get; set; } = "";

    /// <summary>Base64. Loaded from the key vault at startup.</summary>
    public string MacKey { get; set; } = "";
}

/// <summary>
/// Protects driver PII columns (licence number, home address).
/// Stored format: base64( iv[16] | ciphertext | tag[32] ), encrypt-then-MAC.
/// </summary>
public sealed class FieldProtector : IFieldProtector, IDisposable
{
    // The v2 driver app decrypts these offline and only knows this key length.
    // Do not raise it until v2 is retired (FLEET-2210).
    private const int KeyBits = 128;
    private const int IvBytes = 16;
    private const int TagBytes = 32;

    private readonly byte[] _encKey;
    private readonly byte[] _macKey;

    public FieldProtector(IOptions<FieldProtectionOptions> options)
    {
        _encKey = Convert.FromBase64String(options.Value.EncryptionKey);
        _macKey = Convert.FromBase64String(options.Value.MacKey);
        if (_encKey.Length * 8 != KeyBits)
        {
            throw new InvalidOperationException($"Field encryption key must be {KeyBits} bits.");
        }
    }

    public string Protect(string plaintext)
    {
        using var aes = Aes.Create();
        aes.KeySize = KeyBits;
        aes.Key = _encKey;
        aes.GenerateIV();

        byte[] ct = aes.EncryptCbc(Encoding.UTF8.GetBytes(plaintext), aes.IV, PaddingMode.PKCS7);
        byte[] body = [.. aes.IV, .. ct];
        byte[] tag = HMACSHA256.HashData(_macKey, body);
        return Convert.ToBase64String([.. body, .. tag]);
    }

    public string Unprotect(string protectedValue)
    {
        byte[] all = Convert.FromBase64String(protectedValue);
        if (all.Length < IvBytes + TagBytes + 16)
        {
            throw new CryptographicException("Protected value is too short.");
        }

        ReadOnlySpan<byte> body = all.AsSpan(0, all.Length - TagBytes);
        ReadOnlySpan<byte> tag = all.AsSpan(all.Length - TagBytes);
        if (!CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(_macKey, body), tag))
        {
            throw new CryptographicException("Protected value failed its integrity check.");
        }

        using var aes = Aes.Create();
        aes.KeySize = KeyBits;
        aes.Key = _encKey;
        byte[] pt = aes.DecryptCbc(body[IvBytes..], body[..IvBytes], PaddingMode.PKCS7);
        return Encoding.UTF8.GetString(pt);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_encKey);
        CryptographicOperations.ZeroMemory(_macKey);
    }
}
