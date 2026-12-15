using Duende.IdentityServer.Models;
using IdentityService.Pages;

namespace IdentityService.Services;

public enum PostSignInRedirectKind
{
    Redirect,
    LoadingPage,
    Home,
    Invalid
}

public sealed record PostSignInRedirect(PostSignInRedirectKind Kind, string? Url);

public interface IAuthorizationRedirectService
{
    /// <summary>
    /// Rewrites "/connect/authorize/callback" return URLs to the original
    /// "/connect/authorize" endpoint. Returns the input unchanged if no rewrite is needed.
    /// </summary>
    string? NormalizeAuthorizeCallbackReturnUrl(string? returnUrl);

    /// <summary>
    /// Resolves the post sign-in redirect target based on the authorization context
    /// and the return URL, following the standard IdentityServer redirect rules.
    /// </summary>
    PostSignInRedirect ResolvePostSignInRedirect(AuthorizationRequest? context, string? returnUrl);
}

public class AuthorizationRedirectService : IAuthorizationRedirectService
{
    public string? NormalizeAuthorizeCallbackReturnUrl(string? returnUrl)
    {
        if (!string.IsNullOrEmpty(returnUrl) && returnUrl.Contains("/connect/authorize/callback"))
        {
            return returnUrl.Replace("/connect/authorize/callback", "/connect/authorize");
        }

        return returnUrl;
    }

    public PostSignInRedirect ResolvePostSignInRedirect(AuthorizationRequest? context, string? returnUrl)
    {
        if (context != null)
        {
            // This "can't happen", because if the ReturnUrl was null, then the context would be null
            ArgumentNullException.ThrowIfNull(returnUrl);

            return context.IsNativeClient()
                // The client is native, so this change in how to
                // return the response is for better UX for the end user.
                ? new PostSignInRedirect(PostSignInRedirectKind.LoadingPage, returnUrl)
                // we can trust returnUrl since GetAuthorizationContextAsync returned non-null
                : new PostSignInRedirect(PostSignInRedirectKind.Redirect, returnUrl);
        }

        // request for a local page
        if (IsLocalUrl(returnUrl))
        {
            return new PostSignInRedirect(PostSignInRedirectKind.Redirect, returnUrl);
        }

        if (string.IsNullOrEmpty(returnUrl))
        {
            return new PostSignInRedirect(PostSignInRedirectKind.Home, null);
        }

        // user might have clicked on a malicious link - should be logged
        return new PostSignInRedirect(PostSignInRedirectKind.Invalid, returnUrl);
    }

    /// <summary>
    /// Mirrors the logic of ASP.NET Core's UrlHelperBase.IsLocalUrl so the service
    /// stays independent of the MVC infrastructure.
    /// </summary>
    private static bool IsLocalUrl(string? url)
    {
        if (string.IsNullOrEmpty(url))
        {
            return false;
        }

        // Allows "/" or "/foo" but not "//" or "/\".
        if (url[0] == '/')
        {
            if (url.Length == 1)
            {
                return true;
            }

            return url[1] != '/' && url[1] != '\\';
        }

        // Allows "~/" or "~/foo" but not "~//" or "~/\".
        if (url[0] == '~' && url.Length > 1 && url[1] == '/')
        {
            if (url.Length == 2)
            {
                return true;
            }

            return url[2] != '/' && url[2] != '\\';
        }

        return false;
    }
}
