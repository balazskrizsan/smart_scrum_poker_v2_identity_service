using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IdentityService.Services;

public class RegisterService(UserManager<IdentityUser> userManager)
{
    /// <summary>
    /// Creates a new user with a timestamped unique username and stores the nickname as a claim.
    /// </summary>
    public async Task<(IdentityUser user, IdentityResult result)> RegisterUserAsync(string email, string password, string? nickname)
    {
        var user = new IdentityUser
        {
            UserName = UsernameGenerator.GenerateWithTimestamp(nickname),
            Email = email
        };

        var result = await userManager.CreateAsync(user, password);

        if (result.Succeeded && !string.IsNullOrWhiteSpace(nickname))
        {
            await userManager.AddClaimAsync(user, new Claim("nickname", nickname));
        }

        return (user, result);
    }

    public async Task ConfirmEmailAsync(IdentityUser user)
    {
        user.EmailConfirmed = true;
        await userManager.UpdateAsync(user);
    }

    public async Task CleanupDuplicateUsersAsync(IdentityUser user)
    {
        var duplicateUsers = await userManager.Users
            .Where(u => u.Email == user.Email && u.Id != user.Id && !u.EmailConfirmed)
            .ToListAsync();

        foreach (var duplicateUser in duplicateUsers)
        {
            await userManager.DeleteAsync(duplicateUser);
        }
    }
}
