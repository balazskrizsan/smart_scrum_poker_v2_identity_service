using Duende.IdentityServer;
using Duende.IdentityServer.Events;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using IdentityService.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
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
    ISignInOrchestrationService signInOrchestrationService,
    IAuthorizationRedirectService authorizationRedirectService,
    ILogger<Index> logger
)
    : PageModel
{ 
    public ViewModel View { get; set; } = default!;

    [BindProperty] public InputModel Input { get; set; } = default!;

    [BindProperty] public QuickRegisterInputModel QuickRegisterInput { get; set; } = default!;

    public async Task<IActionResult> OnGet(string? returnUrl, bool passwordSet = false, string? frontendReturnUrl = null)
    {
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
            await signInOrchestrationService.SignInWithIdentityServerCookieAsync(HttpContext, user,
                context?.Client.ClientId);

            // quick register completion flow: redirect to the frontend URL carried from the completion token
            if (!string.IsNullOrWhiteSpace(Input.FrontendReturnUrl))
            {
                var frontendUrl = FrontendReturnUrlCodec.Decode(Input.FrontendReturnUrl);
                if (frontendUrl != null)
                {
                    logger.LogInformation("[LocalLogin] Redirecting to frontend URL: {FrontendUrl}", frontendUrl);
                    return Redirect(frontendUrl);
                }

                logger.LogWarning("[LocalLogin] Invalid frontendReturnUrl value, ignoring");
            }

            // If ReturnUrl contains /connect/authorize/callback, it's invalid - fix it
            var returnUrl = authorizationRedirectService.NormalizeAuthorizeCallbackReturnUrl(Input.ReturnUrl);
            if (returnUrl != Input.ReturnUrl)
            {
                logger.LogInformation("[LocalLogin] Fixed invalid ReturnUrl from {OriginalReturnUrl} to {FixedReturnUrl}", Input.ReturnUrl, returnUrl);
            }

            return authorizationRedirectService.ResolvePostSignInRedirect(context, returnUrl).ToActionResult(this);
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
            QuickRegisterInput.Name = UsernameGenerator.GenerateWithTimestamp(QuickRegisterInput.Nickname);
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
            await signInOrchestrationService.SignInWithIdentityServerCookieAsync(HttpContext, user!,
                context?.Client.ClientId, isPersistent: false, eventUserName: "N/A");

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
                var returnUrl = authorizationRedirectService.NormalizeAuthorizeCallbackReturnUrl(QuickRegisterInput.ReturnUrl);
                logger.LogInformation("[QuickReg] Redirecting to authorize endpoint: {ReturnUrl}", returnUrl);
                return Redirect(returnUrl!);
            }

            return authorizationRedirectService.ResolvePostSignInRedirect(context, QuickRegisterInput.ReturnUrl).ToActionResult(this);
        }

        foreach (var error in result.Errors)
        {
            ModelState.AddModelError(string.Empty, error.Description);
        }

        // If we got here, something failed, redisplay form
        return await BuildAndReturnPageAsync(QuickRegisterInput.ReturnUrl);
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