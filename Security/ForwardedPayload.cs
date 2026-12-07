using System.Text.Json;
using System.Text.Json.Nodes;

namespace Jellyfin.Plugin.SeerrProxy.Security;

/// <summary>
/// Strips caller-supplied identity from a request body before it is forwarded to Seerr.
/// </summary>
/// <remarks>
/// The plugin's central promise is that the requester is derived from Jellyfin
/// authentication and from nothing else: it resolves the caller's linked Seerr user and
/// sets <c>X-API-User</c> server-side. Seerr's own request API also accepts a
/// <c>userId</c> in the body and honours it when the calling identity holds
/// <c>MANAGE_REQUESTS</c> — so a body forwarded verbatim would let a caller whose linked
/// Seerr user happens to be privileged file requests as somebody else, straight through
/// a proxy that documents the opposite.
/// <para>
/// Header identity is already safe: the plugin builds a fresh outbound
/// <c>HttpRequestMessage</c> and never copies inbound headers, so a client-supplied
/// <c>X-API-User</c>, <c>X-Api-Key</c>, or cookie cannot reach Seerr. The body is the
/// remaining channel, and this closes it.
/// </para>
/// </remarks>
public static class ForwardedPayload
{
    /// <summary>
    /// Top-level properties that name a Seerr identity and must never come from a client.
    /// </summary>
    private static readonly string[] IdentityProperties =
    [
        "userId",
        "user",
        "requestedBy",
        "modifiedBy"
    ];

    private static readonly JsonDocumentOptions ParseOptions = new() { AllowDuplicateProperties = false };

    /// <summary>
    /// Parses a request body the way this plugin forwards it.
    /// </summary>
    /// <param name="body">The request body.</param>
    /// <returns>The parsed payload.</returns>
    /// <exception cref="JsonException">The body is not JSON this plugin will forward.</exception>
    /// <remarks>
    /// <see cref="JsonNode"/> accepts two kinds of body it cannot later read, and the
    /// exception each raises at that point escaped this plugin's error handling as a 500.
    /// Both are refused here instead, as the same 400 as any other malformed body:
    /// <list type="bullet">
    /// <item>A repeated property name, which is malformed rather than a choice between
    /// values: Seerr's own parser would keep the last one.</item>
    /// <item>A string escaping half a surrogate pair, such as <c>"\ud800"</c>, which JSON's
    /// grammar allows but which is not text, so it cannot be written back out.</item>
    /// </list>
    /// </remarks>
    public static JsonNode? Parse(string body)
    {
        var payload = JsonNode.Parse(body, documentOptions: ParseOptions);
        try
        {
            // Write it once now, which reads every value, so whatever cannot be forwarded
            // fails here rather than mid-request.
            _ = payload?.ToJsonString();
        }
        catch (InvalidOperationException error)
        {
            throw new JsonException("The request body contains a string that is not valid Unicode text.", error);
        }

        return payload;
    }

    /// <summary>
    /// Removes identity-bearing properties from a forwarded payload.
    /// </summary>
    /// <param name="payload">The parsed request body, which may be null.</param>
    /// <param name="removed">The property names that were removed, for logging.</param>
    /// <returns>The payload with identity properties removed.</returns>
    public static JsonNode? StripIdentity(JsonNode? payload, out IReadOnlyList<string> removed)
    {
        if (payload is not JsonObject payloadObject)
        {
            removed = [];
            return payload;
        }

        // Seerr's API is case-sensitive, but a client could try a differently-cased
        // spelling in the hope that some layer normalizes it, so match without regard to
        // case. Materialized before anything is removed: the payload cannot be mutated
        // while it is still being enumerated.
        var matches = payloadObject
            .Select(property => property.Key)
            .Where(key => IdentityProperties.Contains(key, StringComparer.OrdinalIgnoreCase))
            .ToList();

        foreach (var match in matches)
        {
            payloadObject.Remove(match);
        }

        removed = matches;
        return payloadObject;
    }
}
