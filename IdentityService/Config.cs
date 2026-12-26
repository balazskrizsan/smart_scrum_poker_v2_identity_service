using Duende.IdentityServer.Models;

namespace IdentityService;

public static class Config
{
    public static IEnumerable<IdentityResource> IdentityResources =>
    [
        new IdentityResources.OpenId(),
        new IdentityResources.Profile(),
        new IdentityResource("nickname", "User Nickname", ["nickname"])
    ];

    public static IEnumerable<ApiScope> ApiScopes =>
    [
        new("poker.start"),
        new("user.info.read"),
        new("user.quick_register.finish"),
        new("aws.ses"),
        new("board.jira"),
    ];

    public static IEnumerable<ApiResource> ApiResources =>
    [
        new("userinfo.api", "User Info API")
        {
            Scopes = { "user.info.read" }
        },
        new("user.quick_register.finish", "User Quick Register Finish")
        {
            Scopes = { "user.quick_register.finish" }
        },
        new("ssp_aws_services", "SSP AWS Services")
        {
            Scopes = { "aws.ses" },
            ApiSecrets = { new Secret("smart_scrum_poker_aws".Sha256()) }
        },
        new("ssp_board_services", "SSP Board Services")
        {
            Scopes = { "board.jira" }
        }
    ];

    public static IEnumerable<Client> Clients(IConfiguration configuration)
    {
        var frontendRedirectUri = configuration["IdentityServer:FrontendRedirectUri"];
        var frontendCorsOrigin = configuration["IdentityServer:FrontendCorsOrigin"];


        return
        [
            new()
            {
                ClientId = "smart_scrum_poker_frontend",
                RequireClientSecret = false,

                AllowedGrantTypes = GrantTypes.Code,
                AccessTokenLifetime = 3600, // 1 hour
                AbsoluteRefreshTokenLifetime = 2592000, // 30 days
                SlidingRefreshTokenLifetime = 1296000, // 15 days

                RedirectUris = { frontendRedirectUri },
                AllowedCorsOrigins = { frontendCorsOrigin },

                AllowOfflineAccess = true,
                AllowedScopes = { "openid", "profile", "nickname", "poker.start" }
            },
            new()
            {
                ClientId = "smart_scrum_poker_ids",
                ClientSecrets = { new Secret("smart_scrum_poker_ids".Sha256()) },
                AllowedGrantTypes = GrantTypes.ClientCredentials,
                AccessTokenLifetime = 3600,
                AllowedScopes = { "user.info.read" }
            },
            new()
            {
                ClientId = "smart_scrum_poker_ids_quick_register_finish",
                ClientSecrets = { new Secret("smart_scrum_poker_ids_quick_register_finish".Sha256()) },
                AllowedGrantTypes = GrantTypes.ClientCredentials,
                AccessTokenLifetime = 3600,
                AllowedScopes = { "user.quick_register.finish" }
            },
            new()
            {
                ClientId = "smart_scrum_poker_aws",
                ClientSecrets = { new Secret("smart_scrum_poker_aws".Sha256()) },
                AllowedGrantTypes = GrantTypes.ClientCredentials,
                AccessTokenLifetime = 3600,
                AllowedScopes = { "aws.ses" }
            },
            new()
            {
                ClientId = "smart_scrum_poker_board",
                ClientSecrets = { new Secret("smart_scrum_poker_board".Sha256()) },
                AllowedGrantTypes = GrantTypes.ClientCredentials,
                AccessTokenLifetime = 3600,
                AllowedScopes = { "board.jira" }
            }
        ];
    }
}
