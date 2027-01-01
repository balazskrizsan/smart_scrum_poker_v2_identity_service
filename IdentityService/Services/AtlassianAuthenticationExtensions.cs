using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Duende.IdentityServer;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;

namespace IdentityService.Services;

/// <summary>
/// Atlassian OAuth 2.0 (3LO) handler registration for external login.
/// Endpoints are configurable via the {configPrefix}:* configuration keys
/// (env vars use double underscore, e.g. Atlassian__AuthorizationEndpoint /
/// AtlassianMock__AuthorizationEndpoint); the hardcoded values are only
/// defaults for the canonical Atlassian endpoints.
///
/// Two registrations can coexist: "atlassian" (real, Atlassian:*) and
/// "atlassian-mock" (CI mock provider, AtlassianMock:*). Each scheme is only
/// registered when its ClientId/ClientSecret are non-empty, so a deployment
/// can enable either, both, or neither.
/// </summary>
public static class AtlassianAuthenticationExtensions
{
    public static AuthenticationBuilder AddAtlassian(
        this AuthenticationBuilder builder,
        IConfiguration configuration,
        string configPrefix = "Atlassian",
        string scheme = "atlassian",
        string displayName = "Login with Atlassian")
    {
        var clientId = configuration[$"{configPrefix}:ClientId"];
        var clientSecret = configuration[$"{configPrefix}:ClientSecret"];
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
        {
            return builder;
        }

        // IsNullOrWhiteSpace-based fallback instead of ??: an empty string in
        // appsettings.json is not null and would silently shadow the default.
        string OrDefault(string? configured, string fallback) =>
            string.IsNullOrWhiteSpace(configured) ? fallback : configured;

        // CallbackPath must differ per scheme: the OAuth handler owns its
        // callback route exclusively, two schemes on the same path collide.
        var callbackPath = OrDefault(configuration[$"{configPrefix}:CallbackPath"], $"/signin-{scheme}");
        var authorizationEndpoint = OrDefault(configuration[$"{configPrefix}:AuthorizationEndpoint"], "https://auth.atlassian.com/authorize");
        var tokenEndpoint = OrDefault(configuration[$"{configPrefix}:TokenEndpoint"], "https://auth.atlassian.com/oauth/token");
        var userInformationEndpoint = OrDefault(configuration[$"{configPrefix}:UserInformationEndpoint"], "https://api.atlassian.com/me");

        return builder.AddOAuth(scheme, displayName, options =>
        {
            options.ClientId = clientId;
            options.ClientSecret = clientSecret;
            options.CallbackPath = callbackPath;
            options.AuthorizationEndpoint = authorizationEndpoint;
            options.TokenEndpoint = tokenEndpoint;
            options.UserInformationEndpoint = userInformationEndpoint;
            // sign the external principal into the exact scheme the quickstart Callback reads —
            // the framework default sign-in scheme can differ from it, causing a cookie write/read mismatch
            options.SignInScheme = IdentityServerConstants.ExternalCookieAuthenticationScheme;
            // keep the external cookie small: tokens are not needed for sign-in,
            // and together with the huge returnUrl they would exceed the browser's ~4KB cookie limit
            // (browser silently drops it -> Callback can't authenticate the external scheme)
            options.SaveTokens = false;
            options.Scope.Add("read:me");
            // no offline_access: tokens are not persisted (SaveTokens=false) and the profile
            // is only read during the sign-in handshake, so a refresh token is never used —
            // a bigger scope list would only make the Atlassian consent screen scarier

            options.ClaimActions.MapJsonKey(ClaimTypes.NameIdentifier, "account_id");
            options.ClaimActions.MapJsonKey(ClaimTypes.Name, "name");
            options.ClaimActions.MapJsonKey(ClaimTypes.Email, "email");
            options.ClaimActions.MapJsonKey("nickname", "nickname");
            options.ClaimActions.MapJsonKey("picture", "picture");

            // Atlassian 3LO requires the audience + prompt params on the authorize redirect.
            // Default prompt is "none" so returning users (who already granted access) skip the
            // consent screen silently; if Atlassian answers with consent_required/login_required
            // the OnRemoteFailure handler below retries the challenge with prompt=consent.
            options.Events = new OAuthEvents
            {
                OnRedirectToAuthorizationEndpoint = context =>
                {
                    var prompt = context.Properties.Items.TryGetValue("prompt", out var configuredPrompt)
                                 && !string.IsNullOrEmpty(configuredPrompt)
                        ? configuredPrompt
                        : "none";
                    var redirectUri = $"{context.RedirectUri}&audience=api.atlassian.com&prompt={prompt}";
                    Logger(context.HttpContext).LogInformation("[Atlassian] authorize redirect (prompt={Prompt}): {RedirectUri}", prompt, redirectUri);
                    context.Response.Redirect(redirectUri);
                    return Task.CompletedTask;
                },
                // silent (prompt=none) flow rejected by Atlassian -> transparently retry with an interactive
                // prompt chosen by the error: consent_required -> consent, login_required/unauthorized -> login
                OnRemoteFailure = context =>
                {
                    var failureMessage = context.Failure?.Message ?? string.Empty;
                    Logger(context.HttpContext).LogWarning("[Atlassian] remote failure: {FailureMessage}", failureMessage);

                    var retryPrompt = failureMessage.Contains("consent_required") ? "consent"
                        : failureMessage.Contains("login_required") || failureMessage.Contains("unauthorized") ? "login"
                        : null;
                    var alreadyRetried =
                        context.Properties?.Items.TryGetValue("prompt", out var currentPrompt) == true
                        && currentPrompt == retryPrompt;

                    if (retryPrompt != null && !alreadyRetried)
                    {
                        var returnUrl =
                            context.Properties?.Items.TryGetValue("returnUrl", out var roundtrippedReturnUrl) == true
                            && !string.IsNullOrEmpty(roundtrippedReturnUrl)
                                ? roundtrippedReturnUrl
                                : "~/";
                        Logger(context.HttpContext).LogInformation("[Atlassian] retrying challenge with prompt={RetryPrompt}", retryPrompt);
                        // scheme is parameterized: hardcoding "atlassian" would bounce
                        // the mock scheme's silent-retry through the REAL Atlassian provider
                        context.Response.Redirect(
                            $"/ExternalLogin/Challenge?scheme={scheme}&returnUrl={Uri.EscapeDataString(returnUrl)}&prompt={retryPrompt}");
                        context.HandleResponse();
                    }
                    return Task.CompletedTask;
                },
                // .NET 10 has no GetClaimsFromUserInfoEndpoint — fetch the profile manually
                // and run the configured claim actions on the response JSON
                OnCreatingTicket = async context =>
                {
                    var request = new HttpRequestMessage(HttpMethod.Get, context.Options.UserInformationEndpoint);
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.AccessToken);

                    var response = await context.Backchannel.SendAsync(request, context.HttpContext.RequestAborted);
                    response.EnsureSuccessStatusCode();

                    using var user = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                    context.RunClaimActions(user.RootElement);
                }
            };
        });
    }

    private static ILogger Logger(HttpContext httpContext) =>
        httpContext.RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("IdentityService.Services.AtlassianAuthentication");
}
