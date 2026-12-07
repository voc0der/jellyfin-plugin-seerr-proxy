using System.Net;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.SeerrProxy.Security;
using Microsoft.AspNetCore.TestHost;

namespace Jellyfin.Plugin.SeerrProxy.Tests;

/// <summary>
/// Hostile requests through the real routing, authentication, controller and Seerr client,
/// checked at the one place that matters: what reaches Seerr.
/// </summary>
/// <remarks>
/// The test server is a stand-in for Kestrel, not a copy of it: it does not repeat Kestrel's
/// request-line parsing, so the path and query decoding exercised here is ASP.NET routing's,
/// after <see cref="Uri"/> has done what any client would. The invariants are checked on the
/// outbound request itself, after all of that, rather than on what the caller sent.
/// </remarks>
public sealed partial class SeerrProxyHttpTests(ITestOutputHelper output)
{
    private static readonly string[] AttackMethods = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

    private static readonly string[] IdentityProperties = ["userId", "user", "requestedBy", "modifiedBy"];

    private static readonly string[] AttackerValues = ["999", "attacker-key", "attacker-session", "evil.test", "127.0.0.1"];

    private static readonly (string Method, string Path)[] WellFormedCalls =
    [
        .. FuzzInputs.AllowedPaths.Select(path => ("GET", path)),
        ("POST", "request"), ("POST", "request"), ("PUT", "request/42"), ("DELETE", "request/42"),
    ];

    public sealed record HttpAttack(string Method, string Target, string? Token, bool Native, string[] Headers, string? Body);

    [Fact]
    [Trait("Category", "Fuzz")]
    public async Task Fuzzed_requests_reach_seerr_only_when_allowlisted_and_only_as_the_caller()
    {
        // Limits high enough that the campaign measures the proxy, not the rate limiter,
        // which has its own tests.
        using var host = await Start(proxyLimit: 1_000_000, authenticationLimit: 1_000_000);
        using var client = host.GetTestClient();
        var statuses = new SortedDictionary<int, int>();
        var forwardedTotal = 0;

        await new FuzzCampaign(output).Run("proxy-pipeline", Generate, async attack =>
        {
            HttpRequestMessage request;
            try
            {
                request = Build(attack);
            }
            catch (Exception error) when (error is UriFormatException or FormatException or InvalidOperationException)
            {
                // Not a request any client could send.
                return;
            }

            _sent.Clear();
            using (request)
            {
                HttpResponseMessage response;
                try
                {
                    response = await client.SendAsync(request, TestContext.Current.CancellationToken);
                }
                catch (InvalidOperationException error) when (error.Message.Contains("null characters", StringComparison.Ordinal))
                {
                    // The test server decodes the path itself and throws on a NUL; Kestrel
                    // refuses the same request line with a 400 before the plugin sees it.
                    Assert.Empty(_sent);
                    return;
                }

                using (response)
                {
                    Assert.NotEqual(HttpStatusCode.InternalServerError, response.StatusCode);
                    statuses[(int)response.StatusCode] = statuses.GetValueOrDefault((int)response.StatusCode) + 1;
                }
            }

            var (linkedUser, jellyfinId) = attack.Token switch
            {
                Alice => ("7", AliceId.ToString("N")),
                Bob => ("8", BobId.ToString("N")),
                _ => (null, null),
            };

            var sent = _sent.ToArray();
            if (attack.Token is null or "invalid" or "server-key")
            {
                Assert.Empty(sent);
                return;
            }

            var lookups = sent.Where(call => call.Path.StartsWith("/api/v1/user/jellyfin/", StringComparison.Ordinal)).ToArray();
            var forwarded = sent.Except(lookups).ToArray();
            Assert.True(forwarded.Length <= 1, $"{forwarded.Length} calls were forwarded for one request");
            forwardedTotal += forwarded.Length;
            if (jellyfinId is null)
            {
                Assert.Empty(forwarded);
                return;
            }

            Assert.All(lookups, lookup => Assert.EndsWith("/" + jellyfinId, lookup.Path, StringComparison.Ordinal));
            foreach (var call in forwarded)
            {
                Assert.StartsWith("/api/v1/", call.Path, StringComparison.Ordinal);
                var relative = call.Path["/api/v1/".Length..];
                Assert.True(ApiAllowlist.IsAllowed(call.Method, relative), $"{call.Method} {call.Path} reached Seerr");

                Assert.Equal(linkedUser, call.Headers["X-API-User"]);
                Assert.Equal(SeerrKey, call.Headers["X-Api-Key"]);
                foreach (var header in call.Headers.Keys)
                {
                    Assert.Contains(header, (string[])["X-API-User", "X-Api-Key"], StringComparer.OrdinalIgnoreCase);
                }

                Assert.All(AttackerValues, value =>
                    Assert.DoesNotContain(value, string.Join("\n", call.Headers.Values), StringComparison.Ordinal));

                if (!string.IsNullOrEmpty(call.Body))
                {
                    using var document = JsonDocument.Parse(call.Body);
                    if (document.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var property in document.RootElement.EnumerateObject())
                        {
                            Assert.DoesNotContain(property.Name, IdentityProperties, StringComparer.OrdinalIgnoreCase);
                        }
                    }
                }
            }
        });

        // A campaign in which nothing reached Seerr would pass every check above and prove
        // nothing about what gets forwarded.
        output.WriteLine($"proxy-pipeline: {forwardedTotal} requests reached Seerr; responses: "
            + string.Join(", ", statuses.Select(status => $"{status.Key} x{status.Value}")));
        Assert.True(forwardedTotal > 0, "No request reached Seerr, so the campaign checked nothing it forwarded.");
    }

    private static HttpAttack Generate(Random random, int iteration)
    {
        var path = FuzzInputs.Path(random, iteration);
        var query = FuzzInputs.Query(random, iteration);
        var known = FuzzInputs.KnownPaths.Length;

        // Every known attack first as a linked user, where getting through would matter.
        var method = iteration < known ? (iteration % 3 == 0 ? "POST" : "GET") : FuzzInputs.Pick(random, AttackMethods);

        // A third of the rest are calls the proxy should forward, still carrying hostile
        // headers, bodies and credentials, so the checks on what reaches Seerr run on
        // plenty of forwarded requests and not only on the few attacks that get through.
        if (iteration >= known && random.Next(3) == 0)
        {
            (method, path) = FuzzInputs.Pick(random, WellFormedCalls);
            query = FuzzInputs.Pick(random, FuzzInputs.Queries.Where(candidate => candidate.Length == 0 || candidate[0] == '?').ToArray());
        }
        string? token = iteration < known ? Alice : random.Next(20) switch
        {
            < 10 => Alice,
            < 14 => Bob,
            < 16 => "unlinked",
            < 18 => "invalid",
            18 => "server-key",
            _ => null,
        };

        var headers = FuzzInputs.HostileHeaders
            .Where(_ => random.Next(3) == 0)
            .Select(header => header.Name + ": " + header.Value)
            .ToArray();
        var body = method is "POST" or "PUT" || random.Next(5) == 0 ? FuzzInputs.Body(random, iteration) : null;

        return new HttpAttack(method, "/Plugins/SeerrProxy/api/v1/" + path + query, token, random.Next(2) == 0, headers, body);
    }

    private static HttpRequestMessage Build(HttpAttack attack)
    {
        var request = new HttpRequestMessage(new HttpMethod(attack.Method), attack.Target);
        if (attack.Token is not null)
        {
            request.Headers.TryAddWithoutValidation(
                attack.Native ? "Authorization" : "X-Api-Key",
                attack.Native ? $"MediaBrowser Token=\"{attack.Token}\"" : attack.Token);
        }

        foreach (var header in attack.Headers)
        {
            var separator = header.IndexOf(": ", StringComparison.Ordinal);
            request.Headers.TryAddWithoutValidation(header[..separator], header[(separator + 2)..]);
        }

        if (attack.Body is not null)
        {
            request.Content = new StringContent(attack.Body, Encoding.UTF8, "application/json");
        }

        return request;
    }
}
