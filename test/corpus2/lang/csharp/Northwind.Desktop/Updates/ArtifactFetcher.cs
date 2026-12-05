using System;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Northwind.Desktop.Updates;

/// <summary>
/// Downloads update packages and checks them against the checksum file
/// published next to them. Current releases publish "&lt;file&gt;.sha256"; the
/// old Nexus mirror some customers still point at only ever published
/// "&lt;file&gt;.sha1", so that is accepted as a fallback.
/// </summary>
public sealed class ArtifactFetcher
{
    private readonly HttpClient _http;

    public ArtifactFetcher(HttpClient http) => _http = http;

    public async Task<FileInfo> FetchAsync(Uri packageUri, string destination, CancellationToken ct = default)
    {
        var partial = destination + ".partial";
        await using (var file = File.Create(partial))
        await using (var body = await _http.GetStreamAsync(packageUri, ct))
        {
            await body.CopyToAsync(file, ct);
        }

        var (kind, expectedHex) = await GetPublishedChecksumAsync(packageUri, ct);
        var actual = await HashFileAsync(partial, kind, ct);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(expectedHex), actual))
        {
            File.Delete(partial);
            throw new InvalidDataException($"Checksum mismatch for {packageUri} ({kind}).");
        }

        File.Move(partial, destination, overwrite: true);
        return new FileInfo(destination);
    }

    private async Task<(ChecksumKind Kind, string Hex)> GetPublishedChecksumAsync(Uri packageUri, CancellationToken ct)
    {
        foreach (var kind in new[] { ChecksumKind.Sha256, ChecksumKind.Sha1 })
        {
            var sidecar = new Uri(packageUri.AbsoluteUri + kind.Extension());
            using var response = await _http.GetAsync(sidecar, ct);
            if (!response.IsSuccessStatusCode)
                continue;

            var text = (await response.Content.ReadAsStringAsync(ct)).Trim();
            return (kind, text.Split(' ', 2)[0]);
        }
        throw new InvalidDataException($"No checksum is published for {packageUri}.");
    }

    private static async Task<byte[]> HashFileAsync(string path, ChecksumKind kind, CancellationToken ct)
    {
        await using var stream = File.OpenRead(path);
        return kind switch
        {
            ChecksumKind.Sha256 => await SHA256.HashDataAsync(stream, ct),
            ChecksumKind.Sha1 => await SHA1.HashDataAsync(stream, ct),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
    }
}

internal enum ChecksumKind
{
    Sha256,
    Sha1,
}

internal static class ChecksumKindExtensions
{
    public static string Extension(this ChecksumKind kind) => kind switch
    {
        ChecksumKind.Sha256 => ".sha256",
        ChecksumKind.Sha1 => ".sha1",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };
}
