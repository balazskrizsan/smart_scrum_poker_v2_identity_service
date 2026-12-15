using Duende.IdentityServer;
using Duende.IdentityServer.Events;
using Duende.IdentityServer.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Telemetry = IdentityService.Pages.Telemetry;

namespace IdentityService.Services;

public interface ISignInOrchestrationService
{
    /// <summary>
    /// Raises the UserLoginSuccessEvent and the login telemetry metric.
    /// </summary>
    Task RaiseLoginSuccessEventsAsync(IdentityUser user, string? clientId, string? eventUserName = null);

    /// <summary>
    /// Raises the login success events and issues the IdentityServer authentication cookie.
    /// </summary>
    Task SignInWithIdentityServerCookieAsync(HttpContext httpContext, IdentityUser user, string? clientId,
        bool isPersistent = true, string? eventUserName = null);
}

public class SignInOrchestrationService(IEventService events) : ISignInOrchestrationService
{
    public async Task RaiseLoginSuccessEventsAsync(IdentityUser user, string? clientId, string? eventUserName = null)
    {
        var name = eventUserName ?? user.UserName;
        await events.RaiseAsync(new UserLoginSuccessEvent(name, user.Id, name, clientId: clientId));
        Telemetry.Metrics.UserLogin(clientId, IdentityServerConstants.LocalIdentityProvider);
    }

    public async Task SignInWithIdentityServerCookieAsync(HttpContext httpContext, IdentityUser user, string? clientId,
        bool isPersistent = true, string? eventUserName = null)
    {
        await RaiseLoginSuccessEventsAsync(user, clientId, eventUserName);

        // issue authentication cookie with subject ID and username
        var isuser = new IdentityServerUser(user.Id)
        {
            DisplayName = user.UserName
        };

        if (isPersistent)
        {
            // a persistent cookie makes the IDS session survive browser restarts;
            // the lifetime is governed by the cookie middleware (sliding expiration)
            await httpContext.SignInAsync(isuser, new AuthenticationProperties { IsPersistent = true });
        }
        else
        {
            await httpContext.SignInAsync(isuser);
        }
    }
}
