using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Services;

public interface ITokenValidationService
{
    Task<TokenValidationResult> ValidateTokenAsync(string token, string clientId, Dictionary<string, string>? claimMap = null);
}

public class TokenValidationService : ITokenValidationService
{
    private readonly IConfiguration _configuration;
    private readonly HttpClient _httpClient;

    public TokenValidationService(IConfiguration configuration)
    {
        _configuration = configuration;
        var useHttps = string.Equals(configuration["Certificate:UseHttps"], "true",
            StringComparison.OrdinalIgnoreCase);
        // Loopback fetch targets this process's own listener. In IDE/dev runs
        // the listener is HTTPS with a self-signed cert, which must be
        // accepted; in-cluster it is plain HTTP (TLS terminates at ingress).
        var handler = new HttpClientHandler();
        if (useHttps)
        {
            handler.ServerCertificateCustomValidationCallback =
                HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        }
        _httpClient = new HttpClient(handler);
    }

    public async Task<TokenValidationResult> ValidateTokenAsync(string token, string clientId, Dictionary<string, string>? claimMap = null)
    {
        try
        {
            // The JWKS is fetched from this pod's OWN loopback listener, not
            // from the public issuer URL: in the kind CI cluster pod DNS
            // resolves the public issuer host to the REAL UAT IP, so the
            // fetched keys would be foreign and signature validation would
            // always fail (reproduced locally: IDX10503).
            var tokenHandler = new JwtSecurityTokenHandler();
            var port = _configuration["IdentityServer:Port"];
            var useHttps = string.Equals(_configuration["Certificate:UseHttps"], "true",
                StringComparison.OrdinalIgnoreCase);
            var scheme = useHttps ? "https" : "http";
            var jwksJson = await _httpClient.GetStringAsync(
                $"{scheme}://localhost:{port}/.well-known/openid-configuration/jwks");
            var jwks = new JsonWebKeySet(jwksJson);

            var issuerUri = _configuration["IdentityServer:IssuerUri"];
            var validationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = jwks.Keys,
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
