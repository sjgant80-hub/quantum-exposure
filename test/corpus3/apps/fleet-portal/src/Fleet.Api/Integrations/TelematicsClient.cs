using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fleet.Api.Integrations;

public sealed class TelematicsOptions
{
    public Uri BaseAddress { get; set; } = new("https://api.telematics.example.net/");
    public string AccountId { get; set; } = "";
    public string ApiSecret { get; set; } = "";
}

public static class TelematicsRegistration
{
    public static IServiceCollection AddTelematics(this IServiceCollection services, IConfiguration config)
    {
        services.Configure<TelematicsOptions>(config.GetSection("Telematics"));

        services.AddHttpClient<TelematicsClient>((sp, http) =>
            {
                http.BaseAddress = sp.GetRequiredService<IOptions<TelematicsOptions>>().Value.BaseAddress;
                http.Timeout = TimeSpan.FromSeconds(20);
            })
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                SslOptions = new SslClientAuthenticationOptions
                {
                    // Their gateway resets the connection when it sees a TLS 1.3 ClientHello.
                    EnabledSslProtocols = SslProtocols.Tls12,
                },
            });

        return services;
    }
}

/// <summary>Pulls trip and odometer data for vehicles fitted with the vendor's tracker.</summary>
public sealed class TelematicsClient(
    HttpClient http,
    IOptions<TelematicsOptions> options,
    ILogger<TelematicsClient> log)
{
    private readonly TelematicsOptions _opt = options.Value;

    public async Task<IReadOnlyList<TripDto>> GetTripsAsync(
        string vehicleId, DateOnly day, CancellationToken ct = default)
    {
        string path = $"/v2/vehicles/{Uri.EscapeDataString(vehicleId)}/trips?date={day:yyyy-MM-dd}";
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        Sign(request, path);

        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            log.LogWarning("Telematics returned {Status} for {Vehicle}", (int)response.StatusCode, vehicleId);
            response.EnsureSuccessStatusCode();
        }

        return await response.Content.ReadFromJsonAsync<List<TripDto>>(cancellationToken: ct) ?? [];
    }

    // Vendor scheme (API guide rev 7, "Request authentication"):
    //   X-Auth-Signature = lowercase hex of the MAC over  METHOD \n PATH \n TIMESTAMP
    private void Sign(HttpRequestMessage request, string path)
    {
        string ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        string canonical = $"{request.Method.Method}\n{path}\n{ts}";

        using var mac = new HMACMD5(Encoding.UTF8.GetBytes(_opt.ApiSecret));
        string signature = Convert.ToHexString(mac.ComputeHash(Encoding.UTF8.GetBytes(canonical)))
            .ToLowerInvariant();

        request.Headers.Add("X-Auth-Account", _opt.AccountId);
        request.Headers.Add("X-Auth-Timestamp", ts);
        request.Headers.Add("X-Auth-Signature", signature);
    }
}

public sealed record TripDto(string Id, DateTimeOffset Start, DateTimeOffset End, double DistanceKm);
