using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;

namespace Northwind.Desktop.Reports;

/// <summary>
/// One row of the inventory, as produced by the compliance scanner service.
/// </summary>
public sealed record Finding(string Algorithm, string Location, int Count);

/// <summary>
/// Renders the "Cryptography inventory" admin page from findings that the
/// compliance service hands us. Nothing here performs cryptography: it maps
/// algorithm identifiers to human labels and CSS classes, then builds HTML.
/// </summary>
public sealed class AlgorithmInventoryReport
{
    private static readonly IReadOnlyDictionary<string, (string Label, string Css)> Known =
        new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase)
        {
            ["SHA1withRSA"] = ("RSA signature over SHA-1", "alg alg--weak"),
            ["SHA256withECDSA"] = ("ECDSA signature over SHA-256", "alg alg--quantum"),
            ["MD5"] = ("MD5 checksum", "alg alg--broken"),
            ["RC4"] = ("RC4 stream cipher", "alg alg--broken"),
            ["DESede"] = ("Triple DES", "alg alg--broken"),
            ["AES/CBC/PKCS5Padding"] = ("AES in CBC mode", "alg alg--review"),
            ["HmacSHA256"] = ("HMAC with SHA-256", "alg alg--ok"),
            ["PBKDF2WithHmacSHA1"] = ("PBKDF2 over SHA-1", "alg alg--review"),
            ["ML-KEM-768"] = ("ML-KEM-768 (post-quantum)", "alg alg--ok"),
        };

    public string Render(IEnumerable<Finding> findings)
    {
        var rows = findings
            .GroupBy(f => f.Algorithm, StringComparer.OrdinalIgnoreCase)
            .Select(g => (Algorithm: g.Key, Count: g.Sum(f => f.Count), Places: g.Select(f => f.Location).Distinct().ToList()))
            .OrderByDescending(r => Severity(r.Algorithm))
            .ThenByDescending(r => r.Count);

        var html = new StringBuilder();
        html.AppendLine("<table class=\"inventory\">");
        html.AppendLine("  <thead><tr><th>Algorithm</th><th>Uses</th><th>Where</th></tr></thead>");
        html.AppendLine("  <tbody>");
        foreach (var row in rows)
        {
            var (label, css) = Known.TryGetValue(row.Algorithm, out var known)
                ? known
                : (row.Algorithm, "alg alg--unknown");
            html.Append("    <tr><td><span class=\"").Append(css).Append("\">")
                .Append(WebUtility.HtmlEncode(label)).Append("</span></td><td>")
                .Append(row.Count).Append("</td><td>")
                .Append(WebUtility.HtmlEncode(string.Join(", ", row.Places.Take(5))))
                .Append(row.Places.Count > 5 ? $" and {row.Places.Count - 5} more" : string.Empty)
                .AppendLine("</td></tr>");
        }
        html.AppendLine("  </tbody>");
        html.AppendLine("</table>");
        return html.ToString();
    }

    private static int Severity(string algorithm)
    {
        if (!Known.TryGetValue(algorithm, out var known)) return 1;
        return known.Css switch
        {
            var c when c.EndsWith("--broken", StringComparison.Ordinal) => 4,
            var c when c.EndsWith("--weak", StringComparison.Ordinal) => 3,
            var c when c.EndsWith("--quantum", StringComparison.Ordinal) => 2,
            var c when c.EndsWith("--review", StringComparison.Ordinal) => 2,
            _ => 0,
        };
    }
}
