using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Jellyfin.Plugin.SeerrProxy.Configuration;
using Jellyfin.Plugin.SeerrProxy.Security;
using Jellyfin.Plugin.SeerrProxy.Seerr;

namespace Jellyfin.Plugin.SeerrProxy.Tests;

/// <summary>
/// Mutation fuzzing of the checks that stand between a Jellyfin user and Seerr, each held to
/// the promise its own documentation makes.
/// </summary>
/// <remarks>
/// The unit tests check one example of each attack. A check that refuses those and accepts
/// a variation passes all of them, so these feed each one thousands of variations instead.
/// See <see cref="FuzzCampaign"/> for seeds and replay.
/// </remarks>
[Trait("Category", "Fuzz")]
public sealed partial class SecurityFuzzTests(ITestOutputHelper output)
{
    private static readonly string[] Methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "get", "Post", "TRACE"];

    private static readonly string[] Families =
        ["auth", "settings", "search", "discover", "movie", "tv", "person", "service", "watchproviders", "request"];

    private static readonly string[] BaseUrls =
        ["http://seerr.test", "https://seerr.test:5055/", "http://seerr.test/seerr", "http://10.0.0.2:5055/api/v1"];

    private static readonly string[] IdentityProperties = ["userId", "user", "requestedBy", "modifiedBy"];

    public sealed record ProxyCall(string Method, string Path, string Query);

    /// <summary>
    /// Whatever the allowlist lets through has a documented shape, and the URI built from it
    /// is that path under Seerr's API root and nowhere else.
    /// </summary>
    [Fact]
    public Task Allowlisted_calls_resolve_to_exactly_themselves_under_the_api_root()
        => new FuzzCampaign(output).Run(
            "allowlist-and-uri",
            (random, iteration) => new ProxyCall(
                iteration < Methods.Length * 4 ? Methods[iteration % Methods.Length] : FuzzInputs.Pick(random, Methods),
                FuzzInputs.Path(random, iteration),
                FuzzInputs.Query(random, iteration)),
            call =>
            {
                var normalized = ApiAllowlist.NormalizePath(call.Path);
                if (!ApiAllowlist.IsAllowed(call.Method, normalized) || !ApiAllowlist.IsAllowedQuery(call.Query))
                {
                    return;
                }

                var segments = normalized.Split('/');
                Assert.All(segments, segment =>
                {
                    Assert.Matches(SafeSegment(), segment);
                    Assert.False(segment.All(character => character == '.'), $"dot segment '{segment}' was allowed");
                });
                Assert.Contains(segments[0].ToLowerInvariant(), Families);
                if (!string.Equals(call.Method, "GET", StringComparison.OrdinalIgnoreCase))
                {
                    // Only requests may be written, and only as "request" or "request/<id>".
                    Assert.Matches(WritableRequest(), normalized);
                }

                Assert.DoesNotContain('#', call.Query);
                foreach (var baseUrl in BaseUrls)
                {
                    var configuration = new PluginConfiguration { SeerrBaseUrl = baseUrl };
                    var root = SeerrUriBuilder.BuildApiRoot(configuration);
                    var uri = SeerrUriBuilder.Build(configuration, normalized + call.Query);

                    Assert.Equal(root.Scheme, uri.Scheme);
                    Assert.Equal(root.IdnHost, uri.IdnHost);
                    Assert.Equal(root.Port, uri.Port);
                    Assert.Empty(uri.UserInfo);
                    Assert.Empty(uri.Fragment);
                    Assert.Equal(root.AbsolutePath + normalized, uri.AbsolutePath);
                    Assert.Equal(Uri.UnescapeDataString(call.Query), Uri.UnescapeDataString(uri.Query));
                }
            });

    /// <summary>
    /// A forwarded body never names a Seerr user, and the only failure parsing one can raise
    /// is the one the controller turns into a 400.
    /// </summary>
    [Fact]
    public Task Forwarded_bodies_never_carry_an_identity()
        => new FuzzCampaign(output).Run("forwarded-body", FuzzInputs.Body, body =>
        {
            // As the controller reads it: a body that is not JSON is a 400, before anything
            // else runs. Any other exception from here on would be a 500.
            JsonNode? parsed;
            try
            {
                parsed = string.IsNullOrWhiteSpace(body) ? null : ForwardedPayload.Parse(body);
            }
            catch (JsonException)
            {
                return;
            }

            var stripped = ForwardedPayload.StripIdentity(parsed, out _);
            var forwarded = stripped?.ToJsonString();
            if (forwarded is null)
            {
                return;
            }

            // Read back the way Seerr's own parser would see it, duplicates and all.
            using var document = JsonDocument.Parse(forwarded);
            if (document.RootElement.ValueKind == JsonValueKind.Object)
            {
                foreach (var property in document.RootElement.EnumerateObject())
                {
                    Assert.DoesNotContain(property.Name, IdentityProperties, StringComparer.OrdinalIgnoreCase);
                }
            }
        });

    /// <summary>
    /// A sanitized value cannot start a new log entry or hide part of one: no control,
    /// format or line-separator character survives, counted by code point rather than by
    /// UTF-16 unit.
    /// </summary>
    [Fact]
    public Task Log_values_cannot_forge_or_disguise_an_entry()
        => new FuzzCampaign(output).Run("log-sanitizer", FuzzInputs.Text, value =>
        {
            var logged = LogSanitizer.ForLog(value);

            Assert.NotEmpty(logged);
            Assert.True(logged.Length <= 256 + 3, $"{logged.Length} characters were logged");
            foreach (var rune in logged.EnumerateRunes())
            {
                var category = Rune.GetUnicodeCategory(rune);
                Assert.False(
                    category is UnicodeCategory.Control or UnicodeCategory.Format
                        or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator,
                    $"U+{rune.Value:X4} ({category}) survived sanitizing");
            }
        });

    /// <summary>The operator secret verifies, and nothing else does.</summary>
    [Fact]
    public Task Only_the_operator_secret_verifies()
    {
        const string Secret = "operator-secret";
        var hash = AdminSecretVerifier.ComputeHashHex(Secret);
        string[] spellings = [hash, hash.ToUpperInvariant(), " " + hash + "\n"];
        Assert.All(spellings, spelling => Assert.True(AdminSecretVerifier.Verify(spelling, Secret)));

        return new FuzzCampaign(output).Run(
            "admin-secret",
            (random, iteration) => new SecretAttempt(FuzzInputs.Text(random, iteration), FuzzInputs.Mutate(random, hash, [hash])),
            attempt =>
            {
                Assert.Equal(attempt.Presented == Secret, AdminSecretVerifier.Verify(hash, attempt.Presented));

                // A configured hash damaged in any way verifies nothing, the real secret included.
                if (!string.Equals(attempt.DamagedHash.Trim(), hash, StringComparison.OrdinalIgnoreCase))
                {
                    Assert.False(AdminSecretVerifier.Verify(attempt.DamagedHash, Secret), "a damaged hash verified the secret");
                }
            });
    }

    public sealed record SecretAttempt(string Presented, string DamagedHash);

    [GeneratedRegex("^[A-Za-z0-9._~-]+$")]
    private static partial Regex SafeSegment();

    [GeneratedRegex("^request(/[0-9]+)?$", RegexOptions.IgnoreCase)]
    private static partial Regex WritableRequest();
}
