using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Services;

public interface ITokenValidationService
{
    Task<TokenValidationResult> ValidateTokenAsync(string token, string clientId, Dictionary<string, string>? claimMap = null);
}

public class TokenValidationService : ITokenValidationService
{
    private readonly IConfiguration _configuration;
    private readonly IConfigurationManager<OpenIdConnectConfiguration> _configurationManager;

    public TokenValidationService(IConfiguration configuration)
    {
        _configuration = configuration;
        var issuerUri = _configuration["IdentityServer:IssuerUri"];
        _configurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
            $"{issuerUri}/.well-known/openid-configuration",
            new OpenIdConnectConfigurationRetriever());
    }

    public async Task<TokenValidationResult> ValidateTokenAsync(string token, string clientId, Dictionary<string, string>? claimMap = null)
    {
        try
        {
            var tokenHandler = new JwtSecurityTokenHandler();
            var openIdConfig = await _configurationManager.GetConfigurationAsync(CancellationToken.None);

            var issuerUri = _configuration["IdentityServer:IssuerUri"];
            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = openIdConfig.SigningKeys,
                ValidateIssuer = true,
                ValidIssuer = issuerUri,
                ValidateAudience = true,
                ValidAudience = issuerUri,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.Zero
            };

            var principal = tokenHandler.ValidateToken(token, validationParameters, out _);

            var userIdClaim = principal.FindFirst("user_id")?.Value;
            var userEmailClaim = principal.FindFirst("user_email")?.Value;
            var scopeClaim = principal.FindFirst("scope")?.Value;
            var clientClaim = principal.FindFirst("client_id")?.Value;

            if (string.IsNullOrWhiteSpace(userIdClaim) || string.IsNullOrWhiteSpace(userEmailClaim))
            {
                return new TokenValidationResult { IsValid = false, ErrorMessage = "Invalid token claims" };
            }

            if (clientClaim != clientId)
            {
                return new TokenValidationResult { IsValid = false, ErrorMessage = "Client mismatch" };
            }

            var tokenData = new Dictionary<string, string>();
            var dataClaim = principal.FindFirst("data")?.Value;
            if (!string.IsNullOrWhiteSpace(dataClaim))
            {
                tokenData = JsonSerializer.Deserialize<Dictionary<string, string>>(dataClaim) ??
                            new Dictionary<string, string>();
            }

            var extractedClaims = new Dictionary<string, string>();
            if (claimMap != null)
            {
                foreach (var mapping in claimMap)
                {
                    if (tokenData.TryGetValue(mapping.Key, out var value))
                    {
                        extractedClaims[mapping.Value] = value;
                    }
                }
            }

            return new TokenValidationResult
            {
                IsValid = true,
                UserId = userIdClaim,
                Email = userEmailClaim,
                ClientId = clientClaim,
                Scope = scopeClaim,
                Claims = extractedClaims
            };
        }
        catch (Exception ex)
        {
            return new TokenValidationResult
                { IsValid = false, ErrorMessage = $"Token validation failed: {ex.Message}" };
        }
    }
}

public class TokenValidationResult
{
    public bool IsValid { get; set; }
    public string? ErrorMessage { get; set; }
    public string? UserId { get; set; }
    public string? Email { get; set; }
    public string? ClientId { get; set; }
    public string? Scope { get; set; }
    public Dictionary<string, string> Claims { get; set; } = new();
}
