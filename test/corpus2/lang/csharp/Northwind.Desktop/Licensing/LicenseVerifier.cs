using System;
using System.Security.Cryptography;
using System.Text.Json;

namespace Northwind.Desktop.Licensing;

public sealed record LicenseInfo(string Customer, string Edition, DateOnly Expires, int Seats);

public sealed class LicenseException(string message) : Exception(message);

/// <summary>
/// Checks offline licence files. Two generations are in the field:
///   NWL1.&lt;payload&gt;.&lt;sig&gt;   issued 2018-2024
///   NWL2.&lt;payload&gt;.&lt;sig&gt;   issued from 2024
/// Only public keys ship with the app; they are injected by the build.
/// </summary>
public sealed class LicenseVerifier : IDisposable
{
    private readonly string _v1PublicKeyPem;
    private readonly byte[] _v2QX;
    private readonly byte[] _v2QY;
    private RSA? _v1;
    private ECDsa? _v2;

    public LicenseVerifier(string v1PublicKeyPem, byte[] v2QX, byte[] v2QY)
    {
        _v1PublicKeyPem = v1PublicKeyPem ?? throw new ArgumentNullException(nameof(v1PublicKeyPem));
        _v2QX = v2QX ?? throw new ArgumentNullException(nameof(v2QX));
        _v2QY = v2QY ?? throw new ArgumentNullException(nameof(v2QY));
    }

    public LicenseInfo Verify(string licenseText)
    {
        var parts = licenseText.Trim().Split('.');
        if (parts.Length != 3)
            throw new LicenseException("Malformed licence.");

        var payload = Base64UrlDecode(parts[1]);
        var signature = Base64UrlDecode(parts[2]);

        var valid = parts[0] switch
        {
            "NWL1" => VerifyV1(payload, signature),
            "NWL2" => VerifyV2(payload, signature),
            _ => throw new LicenseException($"Unknown licence generation '{parts[0]}'."),
        };
        if (!valid)
            throw new LicenseException("Licence signature is not valid.");

        var info = JsonSerializer.Deserialize<LicenseInfo>(payload)
                   ?? throw new LicenseException("Empty licence.");
        if (info.Expires < DateOnly.FromDateTime(DateTime.UtcNow))
            throw new LicenseException($"Licence expired on {info.Expires:yyyy-MM-dd}.");
        return info;
    }

    private bool VerifyV1(byte[] payload, byte[] signature)
    {
        if (_v1 is null)
        {
            _v1 = RSA.Create();
            _v1.ImportFromPem(_v1PublicKeyPem);
        }
        return _v1.VerifyData(payload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    private bool VerifyV2(byte[] payload, byte[] signature)
    {
        _v2 ??= ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP521,
            Q = new ECPoint { X = _v2QX, Y = _v2QY },
        });
        return _v2.VerifyData(payload, signature, HashAlgorithmName.SHA512,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private static byte[] Base64UrlDecode(string s)
    {
        var padded = s.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
        try
        {
            return Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            throw new LicenseException("Licence is not valid base64url.");
        }
    }

    public void Dispose()
    {
        _v1?.Dispose();
        _v2?.Dispose();
    }
}
