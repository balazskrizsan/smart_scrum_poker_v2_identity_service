namespace IdentityService.Services;

public static class UsernameGenerator
{
    /// <summary>
    /// Generates a unique username from the nickname by appending a timestamp,
    /// e.g. "john_20261215_214233".
    /// </summary>
    public static string GenerateWithTimestamp(string? nickname)
    {
        var now = DateTime.Now;
        var timestamp = now.ToString("yyyyMMdd_HHmmss");

        return $"{nickname}_{timestamp}";
    }
}
