using System.Security.Cryptography.X509Certificates;
using Duende.IdentityServer;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.EntityFramework.DbContexts;
using IdentityServer.Services;
using IdentityService;
using IdentityService.Database;
using IdentityService.Repositories;
using IdentityService.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Serilog;

Log.Logger = new LoggerConfiguration()
    .WriteTo.Console()
    .CreateBootstrapLogger();

Log.Information("Starting...");

var builder = WebApplication.CreateBuilder(args);

builder.Configuration.AddEnvironmentVariables();

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
var migrationsAssembly = typeof(Config).Assembly.GetName().Name;

builder.Services.AddRazorPages();
builder.Services.AddControllers();

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("user.info.read", policy => policy.RequireClaim("scope", "user.info.read"));
});

var logState = new LogState();
builder.Services.AddSingleton(logState);

var envName = builder.Configuration["ASPNETCORE_ENVIRONMENT"] ?? "dev";
var appName = builder.Configuration["Logging:AppName"] ?? "identity_service";

builder.Host.UseSerilog((context, services, loggerConfiguration) =>
{
    LogConfig.ConfigureLogger(context.Configuration, envName, appName, logState, loggerConfiguration);
});

builder.Services.AddDbContext<ApplicationDbContext>(options =>
{
    options.UseNpgsql(connectionString, sqlOptions =>
    {
        sqlOptions.MigrationsAssembly(migrationsAssembly);
        sqlOptions.EnableRetryOnFailure(5, TimeSpan.FromSeconds(10), null);
    });
});
builder.Services.AddDbContext<PersistedGrantDbContext>(options =>
{
    options.UseNpgsql(connectionString, sqlOptions =>
    {
        sqlOptions.MigrationsAssembly(migrationsAssembly);
        sqlOptions.EnableRetryOnFailure(5, TimeSpan.FromSeconds(10), null);
    });
});
builder.Services.AddIdentity<IdentityUser, IdentityRole>()
    .AddEntityFrameworkStores<ApplicationDbContext>();
builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.SameSite = SameSiteMode.None;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.Domain = builder.Configuration["Cookie:Domain"];
    options.ExpireTimeSpan = TimeSpan.FromDays(30);
    options.SlidingExpiration = true;
});
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(Directory.GetCurrentDirectory(), "/mnt/k8s/ids-dpkeys")))
    .SetApplicationName("smart-scrum-poker");
builder.Services.AddScoped<UserInputValidationService>();
builder.Services.AddScoped<QuicRegisterService>();
builder.Services.AddScoped<RegisterService>();
builder.Services.AddScoped<TokenGeneratorService>();
builder.Services.AddScoped<AwsSesService>();
builder.Services.AddScoped<ITokenValidationService, TokenValidationService>();
builder.Services.AddScoped<IExternalProviderRepository, ExternalProviderRepository>();
builder.Services.AddScoped<IExternalProviderService, ExternalProviderService>();
builder.Services.AddScoped<IUserLookupService, UserLookupService>();
builder.Services.AddScoped<ILoginModelBuilderService, LoginModelBuilderService>();
builder.Services.AddScoped<INicknameService, NicknameService>();
builder.Services.AddScoped<IAuthorizationRedirectService, AuthorizationRedirectService>();
builder.Services.AddScoped<ISignInOrchestrationService, SignInOrchestrationService>();
builder.Services.AddScoped<IQuickRegisterCompletionService, QuickRegisterCompletionService>();
builder.Services.AddScoped<ILogoutService, LogoutService>();
builder.Services.AddIdentityServer(options =>
    {
        options.Events.RaiseErrorEvents = true;
        options.Events.RaiseInformationEvents = true;
        options.Events.RaiseFailureEvents = true;
        options.Events.RaiseSuccessEvents = true;
        options.IssuerUri = builder.Configuration["IdentityServer:IssuerUri"];
        options.EmitStaticAudienceClaim = false;
        options.Authentication.CookieLifetime = TimeSpan.FromDays(30);
        options.Authentication.CookieSlidingExpiration = true;
    })
    .AddAspNetIdentity<IdentityUser>()
    .AddInMemoryIdentityResources(Config.IdentityResources)
    .AddInMemoryApiResources(Config.ApiResources)
    .AddInMemoryApiScopes(Config.ApiScopes)
    .AddInMemoryClients(Config.Clients(builder.Configuration))
    .AddOperationalStore(options => options.ConfigureDbContext = db => db.UseNpgsql(connectionString));

// Atlassian (Jira) external login — endpoints/credentials come from the Atlassian:* config keys
// (see Services/AtlassianAuthenticationExtensions.cs). The optional CI mock provider registers
// as a SEPARATE scheme ("atlassian-mock", AtlassianMock:* keys); both may be active at once and
// the login page renders one button per registered scheme, so the e2e suites pick the provider.
builder.Services.AddAuthentication()
    .AddAtlassian(builder.Configuration)
    .AddAtlassian(builder.Configuration, "AtlassianMock", "atlassian-mock", "Login with Atlassian (mock)");

builder.Services.Configure<IdentityServerOptions>(options =>
{
    options.Authentication.CookieSameSiteMode = SameSiteMode.None;
});

builder.Services.Configure<CookieAuthenticationOptions>(IdentityServerConstants.DefaultCookieAuthenticationScheme, options =>
{
    options.Cookie.SameSite = SameSiteMode.None;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.ExpireTimeSpan = TimeSpan.FromDays(30);
    options.SlidingExpiration = true;
});

builder.Services.Configure<CookieAuthenticationOptions>(IdentityServerConstants.ExternalCookieAuthenticationScheme, options =>
{
    // same posture as the OAuth correlation cookie (which round-trips fine across the Atlassian redirect)
    options.Cookie.SameSite = SameSiteMode.None;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
});

// The nginx ingress terminates TLS and forwards http; without honoring X-Forwarded-Proto
// Request.Scheme stays http and the Atlassian OAuth handler builds an unregistered
// http:// redirect_uri. Known networks/proxies must be cleared because the ingress pod IP
// is not in the default (loopback-only) trusted list, otherwise the headers are ignored.
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders =
        ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedHost | ForwardedHeaders.XForwardedProto;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
});

builder.WebHost.ConfigureKestrel(options =>
{
    var port = int.Parse(builder.Configuration["IdentityServer:Port"] ?? "80");
    var useHttps = builder.Configuration.GetValue<bool>("Certificate:UseHttps");
    var certPath = builder.Configuration["Certificate:Path"];
    var certPassword = builder.Configuration["Certificate:Password"];

    options.ListenAnyIP(port, listenOptions =>
    {
        if (useHttps && !string.IsNullOrEmpty(certPath))
        {
            try
            {
                listenOptions.UseHttps(new X509Certificate2(certPath, certPassword));
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Certificate error: {ex.Message}");
            }
        }
    });
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var services = scope.ServiceProvider;
    try
    {
        var applicationDbContext = services.GetRequiredService<ApplicationDbContext>();
        applicationDbContext.Database.Migrate();

        var persistedGrantDbContext = services.GetRequiredService<PersistedGrantDbContext>();
        persistedGrantDbContext.Database.Migrate();
    }
    catch (Exception ex)
    {
        var logger = services.GetRequiredService<ILogger<Program>>();
        logger.LogError(ex, "An error occurred while migrating the database.");
        // Fail fast: the pod gets restarted and retries the migration instead of
        // running with an unmigrated database (e.g. ids-psql still initializing).
        throw;
    }
}

app.UseForwardedHeaders();
if (builder.Configuration.GetValue<bool>("Certificate:UseHttps"))
{
    app.UseHttpsRedirection();
}

app.Use(async (context, next) =>
{
    context.Response.Headers.Add("Content-Security-Policy", "default-src 'self'; img-src 'self' https://smart-scrum-poker-static.s3.us-east-1.amazonaws.com; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self';");
    await next();
});

app.UseMiddleware<HttpsRewriteMiddleware>();
app.UseIdentityServer();

app.UseStaticFiles();
app.UseRouting();
app.UseAuthorization();
app.MapControllers();
app.MapRazorPages().RequireAuthorization();

if (args.Contains("/seed"))
{
    Log.Information("Seeding database");
    SeedData.EnsureSeedData(app);
    Log.Information("Seeding complete");
}
else
{
    app.Run();
}