using System.Security.Claims;
using System.Text;
using Fido2NetLib;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using Web.Models.Configuration;
using Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

builder.Services.AddControllersWithViews().AddRazorRuntimeCompilation();
builder.Services.Configure<JwtOptions>(builder.Configuration.GetSection(JwtOptions.SectionName));
builder.Services.AddSingleton<DemoUserStore>();
builder.Services.AddSingleton<IssuedTokenStore>();
builder.Services.AddSingleton<JwtTokenService>();
builder.Services.AddSingleton<PasskeyCredentialStore>();

builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(o => o.IdleTimeout = TimeSpan.FromMinutes(5));

builder.Services.AddSingleton(new Fido2NetLib.Fido2(new Fido2NetLib.Fido2Configuration
{
    RPID         = "localhost",
    RPName       = "Zero Trust Auth Demo",
    Origins      = new HashSet<string> { "https://localhost:8101" }
}));

// HttpClient for OrdersApi � used by OrdersController (Exercise 2)
builder.Services.AddHttpClient<OrdersApiClient>(client =>
{
    client.BaseAddress = new Uri("https+http://ordersapi");
});

// HttpClient for the Reports Service — used by the Audit log and the Verify page.
// The service defaults give every client one shared circuit breaker; a stopped Reports
// Service must not trip it for the Orders API, so this client opts out and the Audit
// log bounds each call with its own timeout instead.
#pragma warning disable EXTEXP0001 // RemoveAllResilienceHandlers is marked experimental
builder.Services.AddHttpClient<ReportsApiClient>(client =>
{
    client.BaseAddress = new Uri("https+http://reportsservice");
})
.RemoveAllResilienceHandlers();
#pragma warning restore EXTEXP0001
builder.Services.AddScoped<AuditLogService>();
builder.Services.AddSingleton<OrdersOutcomeLog>();

var jwtOptions = builder.Configuration.GetSection(JwtOptions.SectionName).Get<JwtOptions>() ?? new JwtOptions();
var signingKey  = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtOptions.SigningKey));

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
            IssuerSigningKey         = signingKey,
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
