using IdentityService.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace IdentityService.Pages.Account.QuickRegisterFinish;

[SecurityHeaders]
[AllowAnonymous]
public class Index(
    IQuickRegisterCompletionService completionService)
    : PageModel
{
    public ViewModel View { get; set; } = default!;

    [BindProperty] public InputModel Input { get; set; } = default!;

    public async Task<IActionResult> OnGet(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            ModelState.AddModelError(string.Empty, "Token is required");
            return Page();
        }

        var validationResult = await completionService.ValidateCompletionTokenAsync(token);
        if (!validationResult.IsValid)
        {
            ModelState.AddModelError(string.Empty, validationResult.ErrorMessage);
            return Page();
        }

        Input = new InputModel
        {
            Token = token,
            Email = validationResult.Email,
            UserId = validationResult.UserId
        };

        return Page();
    }

    public async Task<IActionResult> OnPost()
    {
        if (ModelState.IsValid)
        {
            if (Input.Password != Input.ConfirmPassword)
            {
                ModelState.AddModelError(string.Empty, "Passwords do not match");
                return Page();
            }

            var result = await completionService.CompleteRegistrationAsync(Input.Token, Input.Password!);
            if (result.Succeeded)
            {
                return RedirectToPage("/Account/Login/Index",
                    new { passwordSet = true, frontendReturnUrl = result.EncodedFrontendReturnUrl });
            }

            foreach (var error in result.Errors)
            {
                ModelState.AddModelError(string.Empty, error);
            }
        }

        return Page();
    }

    public class ViewModel
    {
    }

    public class InputModel
    {
        public string Token { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string UserId { get; set; } = string.Empty;
        public string? Password { get; set; }
        public string? ConfirmPassword { get; set; }
    }
}
