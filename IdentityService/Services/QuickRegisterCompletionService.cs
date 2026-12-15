using IdentityServer.Services;
using Microsoft.AspNetCore.Identity;

namespace IdentityService.Services;

public class QuickRegisterCompletionResult
{
    private QuickRegisterCompletionResult()
    {
    }

    public bool Succeeded { get; private init; }
    public IReadOnlyList<string> Errors { get; private init; } = Array.Empty<string>();
    public string? EncodedFrontendReturnUrl { get; private init; }

    public static QuickRegisterCompletionResult Success(string? encodedFrontendReturnUrl) =>
        new() { Succeeded = true, EncodedFrontendReturnUrl = encodedFrontendReturnUrl };

    public static QuickRegisterCompletionResult Failure(params string[] errors) =>
        new() { Succeeded = false, Errors = errors };

    public static QuickRegisterCompletionResult Failure(IEnumerable<string> errors) =>
        new() { Succeeded = false, Errors = errors.ToArray() };
}

public interface IQuickRegisterCompletionService
{
    /// <summary>
    /// Validates the quick register finish token: signature, lifetime, client and scope.
    /// </summary>
    Task<TokenValidationResult> ValidateCompletionTokenAsync(string token);

    /// <summary>
    /// Completes the quick registration: validates the token, sets the password,
    /// confirms the e-mail address and cleans up duplicate unconfirmed users.
    /// </summary>
    Task<QuickRegisterCompletionResult> CompleteRegistrationAsync(string token, string password);
}

public class QuickRegisterCompletionService(
    UserManager<IdentityUser> userManager,
    ITokenValidationService tokenValidationService,
    RegisterService registerService) : IQuickRegisterCompletionService
{
    private const string ClientId = "smart_scrum_poker_ids_quick_register_finish";
    private const string RequiredScope = "user.quick_register.finish";

    public async Task<TokenValidationResult> ValidateCompletionTokenAsync(string token)
    {
        var validationResult = await tokenValidationService.ValidateTokenAsync(token, ClientId,
            new Dictionary<string, string>
            {
                { "frontend_url", "frontend_url" }
            });

        if (!validationResult.IsValid)
        {
            return validationResult;
        }

        if (validationResult.Scope != RequiredScope)
        {
            return new TokenValidationResult { IsValid = false, ErrorMessage = "Invalid token scope" };
        }

        return validationResult;
    }

    public async Task<QuickRegisterCompletionResult> CompleteRegistrationAsync(string token, string password)
    {
        var validationResult = await ValidateCompletionTokenAsync(token);
        if (!validationResult.IsValid)
        {
            return QuickRegisterCompletionResult.Failure(validationResult.ErrorMessage ?? "Invalid token");
        }

        var user = await userManager.FindByIdAsync(validationResult.UserId!);
        if (user == null)
        {
            return QuickRegisterCompletionResult.Failure("User not found");
        }

        if (user.Email != validationResult.Email)
        {
            return QuickRegisterCompletionResult.Failure("Email mismatch");
        }

        await userManager.RemovePasswordAsync(user);
        var result = await userManager.AddPasswordAsync(user, password);
        if (!result.Succeeded)
        {
            return QuickRegisterCompletionResult.Failure(result.Errors.Select(e => e.Description));
        }

        await registerService.ConfirmEmailAsync(user);
        await registerService.CleanupDuplicateUsersAsync(user);

        string? encodedFrontendReturnUrl = null;
        if (validationResult.Claims.TryGetValue("frontend_url", out var frontendUrl) &&
            !string.IsNullOrWhiteSpace(frontendUrl))
        {
            encodedFrontendReturnUrl = FrontendReturnUrlCodec.Encode(frontendUrl);
        }

        return QuickRegisterCompletionResult.Success(encodedFrontendReturnUrl);
    }
}
