using System;
using System.IO;
using System.Security.Cryptography;

namespace Northwind.Desktop.Export;

/// <summary>
/// Password-protects the "Export ledger" .nwx file.
/// Format v1, still written by default because the 3.x desktop clients in the
/// field can only read v1:
///     "NWX1" | salt (16) | CBC ciphertext
/// </summary>
public static class ExportProtector
{
    private static readonly byte[] Magic = "NWX1"u8.ToArray();
    private const int SaltSize = 16;
    private const int Iterations = 100_000;
    private const int KeyBytes = 16; // what the v1 reader expects

    public static void Protect(Stream plaintext, Stream output, string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        using var aes = CreateCipher(password, salt);

        output.Write(Magic);
        output.Write(salt);

        using var encryptor = aes.CreateEncryptor();
        using var crypto = new CryptoStream(output, encryptor, CryptoStreamMode.Write, leaveOpen: true);
        plaintext.CopyTo(crypto);
        crypto.FlushFinalBlock();
    }

    public static void Unprotect(Stream input, Stream plaintext, string password)
    {
        Span<byte> magic = stackalloc byte[4];
        input.ReadExactly(magic);
        if (!magic.SequenceEqual(Magic))
            throw new InvalidDataException("Not an NWX1 export file.");

        var salt = new byte[SaltSize];
        input.ReadExactly(salt);

        using var aes = CreateCipher(password, salt);
        using var decryptor = aes.CreateDecryptor();
        using var crypto = new CryptoStream(input, decryptor, CryptoStreamMode.Read, leaveOpen: true);
        try
        {
            crypto.CopyTo(plaintext);
        }
        catch (CryptographicException ex)
        {
            throw new InvalidDataException("Wrong password or damaged export file.", ex);
        }
    }

    private static Aes CreateCipher(string password, byte[] salt)
    {
#pragma warning disable SYSLIB0041 // v1 is defined over the constructor's default PRF; changing it breaks old readers
        using var kdf = new Rfc2898DeriveBytes(password, salt, Iterations);
#pragma warning restore SYSLIB0041

        var aes = Aes.Create();
        aes.KeySize = KeyBytes * 8;
        aes.Key = kdf.GetBytes(KeyBytes);
        aes.IV = kdf.GetBytes(aes.BlockSize / 8);
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        return aes;
    }
}
