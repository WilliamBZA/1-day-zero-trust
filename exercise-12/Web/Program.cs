using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Fido2NetLib;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.IdentityModel.Tokens;
using Web.Models.Configuration;
using Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

EnsureClientCertificate(
    builder.Configuration["Mtls:CertPath"] ?? "certs/web-client.pfx",
    builder.Configuration["Mtls:CertPassword"] ?? "workshop");

builder.Services.AddControllersWithViews().AddRazorRuntimeCompilation();
builder.Services.Configure<JwtOptions>(builder.Configuration.GetSection(JwtOptions.SectionName));
builder.Services.AddSingleton<DemoUserStore>();
builder.Services.AddSingleton<IssuedTokenStore>();
builder.Services.AddSingleton<JwtTokenService>();
builder.Services.AddSingleton<KeyProbeService>();
builder.Services.AddSingleton<IncidentLog>();
builder.Services.AddSingleton<CertificateProbeService>();
builder.Services.AddSingleton<PasskeyCredentialStore>();

builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(o => o.IdleTimeout = TimeSpan.FromMinutes(5));

builder.Services.AddSingleton(new Fido2(new Fido2Configuration
{
    RPID         = "localhost",
    RPName       = "Zero Trust Auth Demo",
    Origins      = new HashSet<string> { "https://localhost:8301" }
}));

// HttpClient for OrdersApi — presents the mTLS client certificate on every call.
// Revoke and lock-out change state on the Orders API: a failed attempt is reported once, never
// retried behind the user's back (the default handler would retry a 5xx three times).
#pragma warning disable EXTEXP0001 // RemoveAllResilienceHandlers is marked experimental
builder.Services.AddHttpClient<OrdersApiClient>(client =>
{
    client.BaseAddress = new Uri("https+http://ordersapi");
})
.ConfigurePrimaryHttpMessageHandler(sp =>
{
    var config = sp.GetRequiredService<IConfiguration>();
    var cert   = new X509Certificate2(
                     config["Mtls:CertPath"]!, config["Mtls:CertPassword"]);
    var handler = new HttpClientHandler();
    handler.ClientCertificates.Add(cert);
    return handler;
})
.RemoveAllResilienceHandlers()
.AddStandardResilienceHandler(options => options.Retry.DisableForUnsafeHttpMethods());
#pragma warning restore EXTEXP0001

// HttpClient for the Reports Service — the Incident response page reads its entries.
// The service defaults give every client one shared circuit breaker; a stopped Reports
// Service must not trip it for the Orders API, so this client opts out of it.
#pragma warning disable EXTEXP0001 // RemoveAllResilienceHandlers is marked experimental
builder.Services.AddHttpClient<ReportsApiClient>(client =>
{
    client.BaseAddress = new Uri("https+http://reportsservice");
})
.RemoveAllResilienceHandlers();
#pragma warning restore EXTEXP0001

var jwtOptions  = builder.Configuration.GetSection(JwtOptions.SectionName).Get<JwtOptions>() ?? new JwtOptions();
var signingKeys = jwtOptions.Keys
    .Select(k => (SecurityKey)new SymmetricSecurityKey(
        Encoding.UTF8.GetBytes(k.Value)) { KeyId = k.Id })
    .ToList();

builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultSignInScheme       = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme    = CookieAuthenticationDefaults.AuthenticationScheme;
    })
    .AddCookie(options =>
    {
        options.LoginPath        = "/Account/Login";
        options.LogoutPath       = "/Account/Logout";
        options.AccessDeniedPath = "/Account/AccessDenied";
    })
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer           = true,
            ValidateAudience         = true,
            ValidateIssuerSigningKey = true,
            ValidateLifetime         = true,
            ValidIssuer              = jwtOptions.Issuer,
            ValidAudience            = jwtOptions.Audience,
            IssuerSigningKeys        = signingKeys,
            ClockSkew                = TimeSpan.FromSeconds(30)
        };
    })
    .AddOpenIdConnect(OpenIdConnectDefaults.AuthenticationScheme, options =>
    {
        var openIdSection = builder.Configuration.GetSection("OpenId");

        options.Authority    = openIdSection["Authority"] ?? "https://demo.duendesoftware.com";
        options.ClientId     = openIdSection["ClientId"]  ?? "interactive.public";
        options.ClientSecret = openIdSection["ClientSecret"];
        options.CallbackPath = openIdSection["CallbackPath"] ?? "/signin-oidc";
        options.ResponseType = "code";
        options.UsePkce      = true;
        options.SaveTokens   = true;
        options.GetClaimsFromUserInfoEndpoint = true;
        options.TokenValidationParameters.NameClaimType = "preferred_username";

        options.Events.OnTokenValidated = context =>
        {
            ClaimsIdentity? identity = context.Principal?.Identities.FirstOrDefault();
            if (identity is null) return Task.CompletedTask;

            string? displayName = context.Principal?.FindFirst("preferred_username")?.Value
                ?? context.Principal?.FindFirst("name")?.Value
                ?? context.Principal?.FindFirst("sub")?.Value;

            if (!string.IsNullOrWhiteSpace(displayName) && !identity.HasClaim(c => c.Type == ClaimTypes.Name))
                identity.AddClaim(new Claim(ClaimTypes.Name, displayName));

            return Task.CompletedTask;
        };

        options.Scope.Clear();
        options.Scope.Add("openid");
        options.Scope.Add("profile");
        options.Scope.Add("email");
    });

builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
    options.AddPolicy("ApiRead", policy => policy.RequireAuthenticatedUser().RequireClaim("scope", "api.read"));
});

var app = builder.Build();

app.MapDefaultEndpoints();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();

app.UseSession();
app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets().AllowAnonymous();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();

static void EnsureClientCertificate(string certPath, string password)
{
    if (File.Exists(certPath)) return;
    Directory.CreateDirectory(Path.GetDirectoryName(certPath)!);
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest(
        "CN=ZeroTrustDemo.Web", rsa,
        HashAlgorithmName.SHA256,
        RSASignaturePadding.Pkcs1);
    var cert = req.CreateSelfSigned(
        DateTimeOffset.UtcNow.AddDays(-1),
        DateTimeOffset.UtcNow.AddYears(2));
    File.WriteAllBytes(certPath, cert.Export(X509ContentType.Pfx, password));
}
