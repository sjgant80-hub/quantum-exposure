using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Web;

namespace Northwind.Desktop.Integrations;

/// <summary>
/// Signs requests to the accounting partner's API, which still speaks OAuth 1.0a
/// (RFC 5849) and accepts exactly one signature method.
/// </summary>
public sealed class OAuth1Signer
{
    private const string SignatureMethod = "HMAC-SHA1";

    private readonly string _consumerKey;
    private readonly string _consumerSecret;
    private readonly string _token;
    private readonly string _tokenSecret;

    public OAuth1Signer(string consumerKey, string consumerSecret, string token, string tokenSecret)
    {
        _consumerKey = consumerKey;
        _consumerSecret = consumerSecret;
        _token = token;
        _tokenSecret = tokenSecret;
    }

    public void Sign(HttpRequestMessage request, IReadOnlyDictionary<string, string>? formFields = null)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException("Request has no URI.");
        var oauth = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["oauth_consumer_key"] = _consumerKey,
            ["oauth_nonce"] = Guid.NewGuid().ToString("N"),
            ["oauth_signature_method"] = SignatureMethod,
            ["oauth_timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            ["oauth_token"] = _token,
            ["oauth_version"] = "1.0",
        };

        var baseString = BuildBaseString(request.Method, uri, oauth, formFields);
        oauth["oauth_signature"] = ComputeSignature(baseString);

        var header = string.Join(", ", oauth.Select(p => $"{Encode(p.Key)}=\"{Encode(p.Value)}\""));
        request.Headers.Authorization = new AuthenticationHeaderValue("OAuth", header);
    }

    private string ComputeSignature(string baseString)
    {
        var key = Encoding.ASCII.GetBytes($"{Encode(_consumerSecret)}&{Encode(_tokenSecret)}");
        using var hmac = new HMACSHA1(key);
        return Convert.ToBase64String(hmac.ComputeHash(Encoding.ASCII.GetBytes(baseString)));
    }

    private static string BuildBaseString(
        HttpMethod method,
        Uri uri,
        IReadOnlyDictionary<string, string> oauth,
        IReadOnlyDictionary<string, string>? formFields)
    {
        var all = new List<KeyValuePair<string, string>>(oauth);
        var query = HttpUtility.ParseQueryString(uri.Query);
        foreach (string? name in query.AllKeys)
        {
            if (name is null) continue;
            foreach (var value in query.GetValues(name) ?? Array.Empty<string>())
                all.Add(new(name, value));
        }
        if (formFields is not null)
            all.AddRange(formFields);

        var normalized = string.Join("&", all
            .Select(p => (Key: Encode(p.Key), Value: Encode(p.Value)))
            .OrderBy(p => p.Key, StringComparer.Ordinal)
            .ThenBy(p => p.Value, StringComparer.Ordinal)
            .Select(p => $"{p.Key}={p.Value}"));

        var baseUri = $"{uri.Scheme.ToLowerInvariant()}://{uri.Authority.ToLowerInvariant()}{uri.AbsolutePath}";
        return $"{method.Method.ToUpperInvariant()}&{Encode(baseUri)}&{Encode(normalized)}";
    }

    private static string Encode(string value) => Uri.EscapeDataString(value);
}
