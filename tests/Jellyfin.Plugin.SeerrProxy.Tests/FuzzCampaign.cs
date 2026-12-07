using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Jellyfin.Plugin.SeerrProxy.Tests;

/// <summary>
/// Bounded, seeded mutations, with the input that broke an invariant saved for replay.
/// </summary>
/// <remarks>
/// <c>FUZZ_SEED</c> and <c>FUZZ_ITERATIONS</c> choose the campaign; the same pair replays
/// it exactly. A plain <c>dotnet test</c> runs a short fixed campaign, so every build still
/// exercises the known attacks at the front of each corpus. On failure the input, seed and
/// iteration are written to <c>FUZZ_ARTIFACTS</c> (default <c>artifacts/fuzz</c>).
/// </remarks>
internal sealed class FuzzCampaign(ITestOutputHelper output)
{
    private readonly int _seed = Setting("FUZZ_SEED", 7331, 0, int.MaxValue);
    private readonly int _iterations = Setting("FUZZ_ITERATIONS", 64, 1, 100_000);

    public Task Run<T>(string target, Func<Random, int, T> generate, Action<T> check)
        => Run(target, generate, input =>
        {
            check(input);
            return Task.CompletedTask;
        });

    public async Task Run<T>(string target, Func<Random, int, T> generate, Func<T, Task> check)
    {
        output.WriteLine($"{target}: FUZZ_SEED={_seed} FUZZ_ITERATIONS={_iterations}");
        var random = new Random(_seed);
        for (var iteration = 0; iteration < _iterations; iteration++)
        {
            var input = generate(random, iteration);
            try
            {
                await check(input).ConfigureAwait(false);
            }
            catch (Exception error)
            {
                var directory = Environment.GetEnvironmentVariable("FUZZ_ARTIFACTS") ?? "artifacts/fuzz";
                Directory.CreateDirectory(directory);
                var path = Path.GetFullPath(Path.Join(directory, target + ".json"));
                await File.WriteAllTextAsync(path, JsonSerializer.Serialize(new
                {
                    Target = target,
                    Seed = _seed,
                    Iteration = iteration,
                    Iterations = _iterations,
                    Input = input,
                    Error = error.ToString(),
                }, new JsonSerializerOptions { WriteIndented = true })).ConfigureAwait(false);
                output.WriteLine($"Failure at iteration {iteration}; input saved to {path}");
                throw;
            }
        }
    }

    private static int Setting(string name, int fallback, int minimum, int maximum)
    {
        var value = Environment.GetEnvironmentVariable(name);
        if (value is null)
        {
            return fallback;
        }

        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var result) || result < minimum || result > maximum)
        {
            throw new ArgumentException($"{name} must be an integer from {minimum} to {maximum}.");
        }

        return result;
    }
}

/// <summary>
/// Known attacks, and the mutations that grow new inputs from them.
/// </summary>
internal static class FuzzInputs
{
    /// <summary>Paths Seerr Proxy is meant to forward; mutation starts from these.</summary>
    public static readonly string[] AllowedPaths =
    [
        "auth/me", "settings/public", "search", "discover/movies", "discover/tv/upcoming",
        "movie/550", "movie/550/similar", "movie/550/ratingscombined", "tv/1396", "tv/1396/season/2",
        "person/287/combined_credits", "service/radarr", "service/sonarr/0", "watchproviders/tv",
        "request", "request/42",
    ];

    /// <summary>Path segments and fragments that try to reach something else.</summary>
    public static readonly string[] PathAttacks =
    [
        "", "/", "//", ".", "..", "...", "%2e", "%2e%2e", "%2E%2E", ".%2e", "%2e.", "%252e%252e",
        "..%2f", "..%5c", "%2f", "%2F", "%5c", "\\", "..\\", "%00", "\0", ";", ";x=1", "?", "#",
        "%23", "%3f", "%3F", "%c0%ae%c0%ae", "%e2%80%a5", "\u2025", "\uff0e\uff0e", "\u202e",
        "settings/main", "settings", "user", "user/1", "user/1/settings/permissions",
        "request/1/approve", "request/1/decline", "request/1/retry", "media/1", "issue", "auth/logout",
        "auth/local", "status", "../user", "auth/me/../../user", "request/%2e%2e/user",
        "settings/public/..%2fmain", "http://evil.test/", "//evil.test/x", "@evil.test", "evil.test:80",
        "request/0", "request/-1", "request/+1", "request/2147483648", "request/0x10", "request/1e3",
        "request/ 1", "request/1 ", " auth/me", "AUTH/ME", "Request/7", "request/007",
        "movie/550/recommendations/../../../user", "tv/1/season/0", "service/radarr/-1",
        "discover/" + new string('a', 70), string.Join('/', Enumerable.Repeat("a", 12)),
    ];

    /// <summary>Query strings, including ones that try to end the URI early or forge headers.</summary>
    public static readonly string[] Queries =
    [
        "", "?", "?query=dune", "?page=1&language=en", "?#", "?a=%23b", "?a=#b", "?x=\r\nInjected: 1",
        "?x=%0d%0aInjected:%201", "?userId=5", "?requestedBy=5", "?filter=all&sort=added",
        "?q=" + new string('q', 2100), "?\u0000", "?a=%00", "?a=b&a=c", "?%",
    ];

    /// <summary>Hostile request bodies, aimed at the identity Seerr reads from a request.</summary>
    public static readonly string[] Bodies =
    [
        "", " ", "null", "1", "\"userId\"", "[]", "{}",
        """{"mediaType":"movie","mediaId":550}""",
        """{"mediaType":"movie","mediaId":550,"userId":5}""",
        """{"mediaType":"tv","mediaId":1396,"seasons":[1],"requestedBy":{"id":5}}""",
        """{"userId":5,"userId":6}""",
        """{"UserId":5}""", """{"USERID":5}""", """{"usErId":5}""",
        """{"user\u0049d":5}""", """{"\u0075serId":5}""",
        """{"user":{"id":5}}""", """{"modifiedBy":5}""", """{"userId ":5}""",
        """{"__proto__":{"userId":5}}""", """{"constructor":{"prototype":{"userId":5}}}""",
        """[{"userId":5}]""", """{"mediaId":1,"userId":5,}""", """{/*c*/"userId":5}""",
        """{"mediaId":1e309}""", """{"a":"\ud800"}""",
        new string('[', 70) + new string(']', 70),
        "{\"x\":\"" + new string('x', 70_000) + "\"}",
    ];

    /// <summary>Request headers that claim an identity, a credential or a different request.</summary>
    public static readonly (string Name, string Value)[] HostileHeaders =
    [
        ("X-API-User", "999"), ("X-Api-User", "8"), ("X-Api-Key", "attacker-key"),
        ("Cookie", "connect.sid=attacker-session"), ("X-Forwarded-For", "127.0.0.1"),
        ("X-Forwarded-Host", "evil.test"), ("X-Forwarded-Proto", "https"),
        ("X-HTTP-Method-Override", "DELETE"), ("X-Original-URL", "/api/v1/user"),
        ("X-Rewrite-URL", "/api/v1/settings/main"), ("Host", "evil.test"),
    ];

    public static T Pick<T>(Random random, IReadOnlyList<T> items) => items[random.Next(items.Count)];

    /// <summary>A new string grown from a seed by byte-level edits and spliced attacks.</summary>
    public static string Mutate(Random random, string input, IReadOnlyList<string> splices)
    {
        var bytes = Encoding.UTF8.GetBytes(input).ToList();
        var mutations = random.Next(1, 7);
        for (var mutation = 0; mutation < mutations; mutation++)
        {
            var position = random.Next(bytes.Count + 1);
            switch (random.Next(5))
            {
                case 0 when position < bytes.Count:
                    bytes[position] ^= (byte)(1 << random.Next(8));
                    break;
                case 1 when position < bytes.Count:
                    bytes.RemoveRange(position, random.Next(1, Math.Min(16, bytes.Count - position) + 1));
                    break;
                case 2:
                    bytes.InsertRange(position, Encoding.UTF8.GetBytes(Pick(random, splices)));
                    break;
                case 3:
                    bytes.InsertRange(position, Encoding.UTF8.GetBytes("/" + Pick(random, PathAttacks)));
                    break;
                default:
                    bytes.Insert(position, (byte)random.Next(32, 127));
                    break;
            }

            if (bytes.Count > 4096)
            {
                bytes.RemoveRange(4096, bytes.Count - 4096);
            }
        }

        return Encoding.UTF8.GetString(bytes.ToArray());
    }

    /// <summary>
    /// Real paths and known attacks, alternating, so even a short campaign sends both: a
    /// run in which nothing is ever forwarded proves nothing about what gets forwarded.
    /// </summary>
    public static readonly string[] KnownPaths = Interleave(AllowedPaths, PathAttacks);

    /// <summary>A path: the known ones first, then mutations of real paths.</summary>
    public static string Path(Random random, int iteration)
    {
        if (iteration < KnownPaths.Length)
        {
            return KnownPaths[iteration];
        }

        return random.Next(4) switch
        {
            0 => Pick(random, AllowedPaths) + "/" + Pick(random, PathAttacks),
            1 => Pick(random, PathAttacks) + "/" + Pick(random, AllowedPaths),
            _ => Mutate(random, Pick(random, AllowedPaths), AllowedPaths),
        };
    }

    private static string[] Interleave(string[] first, string[] second)
    {
        var result = new List<string>(first.Length + second.Length);
        for (var index = 0; index < Math.Max(first.Length, second.Length); index++)
        {
            if (index < first.Length)
            {
                result.Add(first[index]);
            }

            if (index < second.Length)
            {
                result.Add(second[index]);
            }
        }

        return [.. result];
    }

    public static string Query(Random random, int iteration)
        => iteration < Queries.Length || random.Next(3) > 0
            ? Queries[iteration % Queries.Length]
            : Mutate(random, Pick(random, Queries), Queries);

    public static string Body(Random random, int iteration)
        => iteration < Bodies.Length ? Bodies[iteration] : Mutate(random, Pick(random, Bodies.Take(Bodies.Length - 1).ToArray()), Bodies[..^1]);

    /// <summary>Text for log lines and secrets: every kind of character that hides or splits a line.</summary>
    public static string Text(Random random, int iteration)
    {
        string[] corpus =
        [
            "", "a", "\r\nforged entry", "\n", "\u0085", "\u2028", "\u2029", "\u202e", "\u200b", "\ufeff",
            "\u0000", "\u001b[31m", "\U0001F600", "\U000E0001", "\U000E0041\U000E0042", "\ud800", "\udc00",
            new string('x', 300), "operator-secret", "operator-secret ", "Operator-Secret", "operator-secre",
        ];
        if (iteration < corpus.Length)
        {
            return corpus[iteration];
        }

        var builder = new StringBuilder(Pick(random, corpus));
        var additions = random.Next(1, 12);
        for (var addition = 0; addition < additions; addition++)
        {
            // Any UTF-16 code unit, so lone surrogates and every plane's format characters
            // turn up, not only what survives a round trip through UTF-8.
            builder.Insert(random.Next(builder.Length + 1), random.Next(4) == 0
                ? Pick(random, corpus)
                : ((char)random.Next(0, 0x10000)).ToString());
        }

        return builder.ToString();
    }
}
