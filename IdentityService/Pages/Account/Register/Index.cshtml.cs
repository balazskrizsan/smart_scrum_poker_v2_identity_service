using IdentityService.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityService.Pages.Register;

[SecurityHeaders]
[AllowAnonymous]
public class Index(
    SignInManager<IdentityUser> signInManager,
    IUserLookupService userLookupService,
    RegisterService registerService,
    ISignInOrchestrationService signInOrchestrationService,
    IAuthorizationRedirectService authorizationRedirectService)
    : PageModel
{
    public ViewModel View { get; set; } = default!;

    [BindProperty]
    public InputModel Input { get; set; } = default!;

    public async Task<IActionResult> OnGet(string? returnUrl)
    {
        Input = new InputModel
        {
            ReturnUrl = returnUrl
        };

        return Page();
    }
        
    public async Task<IActionResult> OnPost()
    {
        if (ModelState.IsValid)
        {
            // block registration if the email already belongs to an activated account
            if (await userLookupService.FindUserByEmailAsync(Input.Email!) != null)
            {
                ModelState.AddModelError(string.Empty, "This e-mail address is already registered. Please log in or use a different e-mail address.");
                return Page();
            }

            var (user, result) = await registerService.RegisterUserAsync(Input.Email!, Input.Password!, Input.Nickname);

            if (result.Succeeded)
            {
                await signInManager.SignInAsync(user, isPersistent: true);
                await signInOrchestrationService.RaiseLoginSuccessEventsAsync(user, clientId: null);

                return authorizationRedirectService.ResolvePostSignInRedirect(null, Input.ReturnUrl).ToActionResult(this);
            }

            foreach (var error in result.Errors)
            {
                ModelState.AddModelError(string.Empty, error.Description);
            }
        }

        // If we got this far, something failed, redisplay form
        return Page();
    }
}
