using System.Text;
using Duende.IdentityServer;
using Duende.IdentityServer.Events;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using IdentityService.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;
using SignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace IdentityService.Pages.Login;

[SecurityHeaders]
[AllowAnonymous]
public class Index(
    IIdentityServerInteractionService interaction,
    IEventService events,
    SignInManager<IdentityUser> signInManager,
    UserInputValidationService validationService,
    QuicRegisterService quicRegisterService,
    ILoginModelBuilderService loginModelBuilderService,
    IUserLookupService userLookupService,
    ILogger<Index> logger
)
    : PageModel
{ 
    public ViewModel View { get; set; } = default!;

    [BindProperty] public InputModel Input { get; set; } = default!;

    [BindProperty] public QuickRegisterInputModel QuickRegisterInput { get; set; } = default!;

    public async Task<IActionResult> OnGet(string? returnUrl, bool passwordSet = false, string? frontendReturnUrl = null)
    {
        logger.LogInformation("[Login OnGet] ReturnUrl: {ReturnUrl}", returnUrl);
        var modelData = await loginModelBuilderService.BuildModelAsync(returnUrl);
        Input = modelData.Input;
        Input.FrontendReturnUrl = frontendReturnUrl;
        QuickRegisterInput = modelData.QuickRegisterInput;
        View = modelData.View;
        View.PasswordSet = passwordSet;

        if (View.IsExternalLoginOnly)
        {
            // we only have one option for logging in and it's an external provider
            return RedirectToPage("/ExternalLogin/Challenge", new { scheme = View.ExternalLoginScheme, returnUrl });
        }

        return Page();
    }

    public async Task<IActionResult> OnPost()
    {
        // check if we are in the context of an authorization request
        var context = await interaction.GetAuthorizationContextAsync(Input.ReturnUrl);

        // Handle QuickRegister button
        if (QuickRegisterInput.Button == "quickregister")
        {
            // the quick register form posts its own ReturnUrl, so the context must be resolved from it
            var quickRegContext = await interaction.GetAuthorizationContextAsync(QuickRegisterInput.ReturnUrl);
            return await HandleQuickRegisterAsync(quickRegContext);
        }

        if (Input.Button == "login")
        {
            return await HandleLocalLoginAsync(context);
        }

        // something went wrong, show form with error
        return await BuildAndReturnPageAsync(Input.ReturnUrl);
    }

    private async Task<IActionResult> HandleLocalLoginAsync(AuthorizationRequest? context)
    {
        var validationResult = validationService.ValidateLocalAccountInput(Input, ModelState);

        if (!validationResult.IsValid)
        {
            return await BuildAndReturnPageAsync(Input.ReturnUrl);
        }

        var user = await userLookupService.FindUserByEmailAsync(Input.Email);

        // validate username/password against in-memory store
        if (user != null && (await signInManager.CheckPasswordSignInAsync(user, Input.Password, false)) ==
            SignInResult.Success)
        {
            await events.RaiseAsync(new UserLoginSuccessEvent(user.UserName, user.Id, user.UserName,
                clientId: context?.Client.ClientId));
            Telemetry.Metrics.UserLogin(context?.Client.ClientId, IdentityServerConstants.LocalIdentityProvider);

            // always issue a persistent cookie so the IDS session survives browser restarts;
            // the lifetime is governed by the cookie middleware (40 days, sliding expiration)
            var props = new AuthenticationProperties
            {
                IsPersistent = true
            };

            // issue authentication cookie with subject ID and username
            var isuser = new IdentityServerUser(user.Id)
            {
                DisplayName = user.UserName
            };

            await HttpContext.SignInAsync(isuser, props);

            // quick register completion flow: redirect to the frontend URL carried from the completion token
            var frontendUrl = DecodeFrontendReturnUrl(Input.FrontendReturnUrl);
            if (frontendUrl != null)
            {
                logger.LogInformation("[LocalLogin] Redirecting to frontend URL: {FrontendUrl}", frontendUrl);
                return Redirect(frontendUrl);
            }

            // If ReturnUrl contains /connect/authorize/callback, it's invalid - fix it
            string returnUrl = Input.ReturnUrl;
            if (!string.IsNullOrEmpty(returnUrl) && returnUrl.Contains("/connect/authorize/callback"))
            {
                returnUrl = returnUrl.Replace("/connect/authorize/callback", "/connect/authorize");
                logger.LogInformation("[LocalLogin] Fixed invalid ReturnUrl from {OriginalReturnUrl} to {FixedReturnUrl}", Input.ReturnUrl, returnUrl);
            }

            if (context != null)
            {
                // This "can't happen", because if the ReturnUrl was null, then the context would be null
                ArgumentNullException.ThrowIfNull(returnUrl, nameof(returnUrl));

                if (context.IsNativeClient())
                {
                    // The client is native, so this change in how to
                    // return the response is for better UX for the end user.
                    return this.LoadingPage(returnUrl);
                }

                // we can trust model.ReturnUrl since GetAuthorizationContextAsync returned non-null
                return Redirect(returnUrl);
            }

            // request for a local page
            if (Url.IsLocalUrl(returnUrl))
            {
                return Redirect(returnUrl);
            }

            if (string.IsNullOrEmpty(returnUrl))
            {
                return Redirect("~/");
            }

            // user might have clicked on a malicious link - should be logged
            throw new ArgumentException("invalid return URL");
        }

        const string error = "invalid credentials";
        await events.RaiseAsync(new UserLoginFailureEvent(Input.Email, error, clientId: context?.Client.ClientId));
        Telemetry.Metrics.UserLoginFailure(context?.Client.ClientId, IdentityServerConstants.LocalIdentityProvider,
            error);
        ModelState.AddModelError(string.Empty, LoginOptions.InvalidCredentialsErrorMessage);

        // something went wrong, show form with error
        return await BuildAndReturnPageAsync(Input.ReturnUrl);
    }

    private async Task<IActionResult> HandleQuickRegisterAsync(AuthorizationRequest? context)
    {
        // Generate name if not provided
        if (string.IsNullOrWhiteSpace(QuickRegisterInput.Name))
        {
            QuickRegisterInput.Name = quicRegisterService.GenerateNicknameWithTimestamp(QuickRegisterInput.Nickname);
        }

        // Validate input using the validation service
        var validationResult = validationService.ValidateQuickRegisterInput(QuickRegisterInput, ModelState);

        if (!validationResult.IsValid)
        {
            return await BuildAndReturnPageAsync(QuickRegisterInput.ReturnUrl);
        }

        // block registration if the email already belongs to an activated account
        if (!string.IsNullOrWhiteSpace(QuickRegisterInput.Email) &&
            await userLookupService.FindUserByEmailAsync(QuickRegisterInput.Email) != null)
        {
            ModelState.AddModelError("QuickRegisterInput.Email", "This e-mail address is already registered. Please log in or use a different e-mail address.");
            return await BuildAndReturnPageAsync(QuickRegisterInput.ReturnUrl);
        }

        // Create user using the quick register service
        var (user, result) = await quicRegisterService.CreateQuickUserAsync(
            QuickRegisterInput.Name,
            QuickRegisterInput.Email,
            QuickRegisterInput.Nickname);

        if (result.Succeeded)
        {
            await events.RaiseAsync(
                new UserLoginSuccessEvent("N/A", user.Id, "N/A", clientId: context?.Client.ClientId)
            );
            Telemetry.Metrics.UserLogin(context?.Client.ClientId, IdentityServerConstants.LocalIdentityProvider);

            var isuser = new IdentityServerUser(user.Id)
            {
                DisplayName = user.UserName
            };

            await HttpContext.SignInAsync(isuser);

            // the frontend claim should point to the app root, not the client redirect endpoint (e.g. auth-callback)
            string? frontendRootUrl = null;
            if (Uri.TryCreate(context?.RedirectUri, UriKind.Absolute, out var redirectUri))
            {
                frontendRootUrl = redirectUri.GetLeftPart(UriPartial.Authority);
            }

            await quicRegisterService.TrySendCompleteRegistrationToken(user, frontendRootUrl);

            logger.LogInformation("[QuickReg] User created and signed in. Context: {HasContext}, ReturnUrl: {ReturnUrl}", context != null, QuickRegisterInput.ReturnUrl);

            // If ReturnUrl is the callback endpoint, redirect to the original authorize endpoint instead
            if (!string.IsNullOrEmpty(QuickRegisterInput.ReturnUrl) && QuickRegisterInput.ReturnUrl.StartsWith("/connect/authorize/callback"))
            {
                // Extract the original authorize parameters and redirect to /connect/authorize
                var returnUrl = QuickRegisterInput.ReturnUrl.Replace("/connect/authorize/callback", "/connect/authorize");
                logger.LogInformation("[QuickReg] Redirecting to authorize endpoint: {ReturnUrl}", returnUrl);
                return Redirect(returnUrl);
            }

            if (context != null)
            {
                ArgumentNullException.ThrowIfNull(QuickRegisterInput.ReturnUrl, nameof(QuickRegisterInput.ReturnUrl));

                if (context.IsNativeClient())
                {
                    return this.LoadingPage(QuickRegisterInput.ReturnUrl);
                }

                return Redirect(QuickRegisterInput.ReturnUrl);
            }

            if (Url.IsLocalUrl(QuickRegisterInput.ReturnUrl))
            {
                return Redirect(QuickRegisterInput.ReturnUrl);
            }

            if (string.IsNullOrEmpty(QuickRegisterInput.ReturnUrl))
            {
                return Redirect("~/");
            }

            throw new ArgumentException("invalid return URL");
        }

        foreach (var error in result.Errors)
        {
            ModelState.AddModelError(string.Empty, error.Description);
        }

        // If we got here, something failed, redisplay form
        return await BuildAndReturnPageAsync(QuickRegisterInput.ReturnUrl);
    }

    private string? DecodeFrontendReturnUrl(string? encoded)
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

        logger.LogWarning("[LocalLogin] Invalid frontendReturnUrl value, ignoring");
        return null;
    }

    private async Task<IActionResult> BuildAndReturnPageAsync(string? returnUrl)
    {
        var frontendReturnUrl = Input?.FrontendReturnUrl;
        var submittedEmail = Input?.Email;
        var submittedNickname = QuickRegisterInput?.Nickname;
        var submittedQuickRegisterEmail = QuickRegisterInput?.Email;

        var modelData = await loginModelBuilderService.BuildModelAsync(returnUrl);
        Input = modelData.Input;
        Input.FrontendReturnUrl = frontendReturnUrl;
        QuickRegisterInput = modelData.QuickRegisterInput;

        // preserve submitted values so the user can fix them instead of retyping
        Input.Email = submittedEmail;
        QuickRegisterInput.Nickname = submittedNickname;
        QuickRegisterInput.Email = submittedQuickRegisterEmail;
        View = modelData.View;

        return Page();
    }
}