using System.Text;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityService.Services;

/// <summary>
/// Encodes/decodes the frontend return URLs that are carried through the
/// quick register completion flow as base64url values.
/// </summary>
public static class FrontendReturnUrlCodec
{
    public static string Encode(string url)
    {
        return WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(url));
    }

    /// <summary>
    /// Decodes the base64url value. Returns null if the value is missing,
    /// malformed, or does not decode to an absolute http(s) URL.
    /// </summary>
    public static string? Decode(string? encoded)
    {
        if (string.IsNullOrWhiteSpace(encoded))
        {
            return null;
        }

        try
        {
            var url = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(encoded));
            if (Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
                (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
            {
                return url;
            }
        }
        catch (FormatException)
        {
        }

        return null;
    }
}
