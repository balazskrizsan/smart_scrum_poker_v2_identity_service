using System.Security.Claims;
using Duende.IdentityModel;
using Duende.IdentityServer;
using Duende.IdentityServer.Events;
using Duende.IdentityServer.Extensions;
using Duende.IdentityServer.Services;
using IdentityService.Pages;
using IdentityService.Pages.Logout;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Telemetry = IdentityService.Pages.Telemetry;

namespace IdentityService.Services;

public class LogoutOrchestrationResult
{
    public string? LogoutId { get; set; }
    public bool RequiresFederatedSignOut { get; set; }
    public string? FederatedScheme { get; set; }
}

public interface ILogoutService
{
    /// <summary>
    /// Decides whether the logout prompt should be shown to the user.
    /// </summary>
    Task<bool> ShouldShowLogoutPromptAsync(ClaimsPrincipal user, string? logoutId);

    /// <summary>
    /// Signs the user out of both the IdentityServer and the ASP.NET Core Identity cookies,
    /// raises the logout events and detects whether a federated sign-out is required.
    /// </summary>
    Task<LogoutOrchestrationResult> SignOutUserAsync(HttpContext httpContext, ClaimsPrincipal user, string? logoutId);
}

public class LogoutService(
    IIdentityServerInteractionService interaction,
    IEventService events) : ILogoutService
{
    public async Task<bool> ShouldShowLogoutPromptAsync(ClaimsPrincipal user, string? logoutId)
    {
        if (user.Identity?.IsAuthenticated != true)
        {
            // if the user is not authenticated, then just show the logged out page
            return false;
        }

        var context = await interaction.GetLogoutContextAsync(logoutId);
        if (context?.ShowSignoutPrompt == false)
        {
            // it's safe to automatically sign-out
            return false;
        }

        return LogoutOptions.ShowLogoutPrompt;
    }

    public async Task<LogoutOrchestrationResult> SignOutUserAsync(HttpContext httpContext, ClaimsPrincipal user, string? logoutId)
    {
        // if there's no current logout context, we need to create one
        // this captures necessary info from the current logged in user
        // this can still return null if there is no context needed
        logoutId ??= await interaction.CreateLogoutContextAsync();

        // delete local authentication cookie
        await httpContext.SignOutAsync(IdentityServerConstants.DefaultCookieAuthenticationScheme);

        // delete ASP.NET Core Identity cookie
        await httpContext.SignOutAsync(IdentityConstants.ApplicationScheme);

        // see if we need to trigger federated logout
        var idp = user.FindFirst(JwtClaimTypes.IdentityProvider)?.Value;

        // raise the logout event
        await events.RaiseAsync(new UserLogoutSuccessEvent(user.GetSubjectId(), user.GetDisplayName()));
        Telemetry.Metrics.UserLogout(idp);

        var result = new LogoutOrchestrationResult { LogoutId = logoutId };

        // if it's a local login we can ignore this workflow
        if (idp != null && idp != IdentityServerConstants.LocalIdentityProvider)
        {
            // we need to see if the provider supports external logout
            if (await httpContext.GetSchemeSupportsSignOutAsync(idp))
            {
                result.RequiresFederatedSignOut = true;
                result.FederatedScheme = idp;
            }
        }

        return result;
    }
}
