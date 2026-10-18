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
builder.Services.AddSingleton<JwtTokenService>();
builder.Services.AddSingleton<PasskeyCredentialStore>();

builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(o => o.IdleTimeout = TimeSpan.FromMinutes(5));

builder.Services.AddSingleton(new Fido2NetLib.Fido2(new Fido2NetLib.Fido2Configuration
{
    RPID         = "localhost",
    RPName       = "Zero Trust Auth Demo",
    Origins      = new HashSet<string> { "https://localhost:7301" }
}));

// HttpClient for OrdersApi — used by OrdersController (Exercise 3)
// What the Orders pages sent and got back: the outbound handler notes whether a bearer
// header left the Web app, the outcome log keeps what came back.
builder.Services.AddSingleton<OutboundHeaderLog>();
builder.Services.AddTransient<OutboundHeaderHandler>();
builder.Services.AddSingleton<OrdersOutcomeLog>();

builder.Services.AddHttpClient<OrdersApiClient>(client =>
{
    client.BaseAddress = new Uri("https+http://ordersapi");
})
.AddHttpMessageHandler<OutboundHeaderHandler>();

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

// ── Exercise 3, TODO 2 ────────────────────────────────────────────────────
// GOAL: Add a FallbackPolicy that requires every endpoint to be accessed by
// an authenticated user. This mirrors the policy you added to OrdersApi in
// TODO 1 — both apps must deny anonymous access by default.
//
// HINT 1 — Call builder.Services.AddAuthorization(options => { ... }).
// HINT 2 — Inside the lambda, set options.FallbackPolicy to a new
//           AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build().
// HINT 3 — See solutions/exercise-3/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓

// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────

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

// ── Exercise 3, TODO 3 ────────────────────────────────────────────────────
// GOAL: The FallbackPolicy you added in TODO 2 blocks anonymous access to
// every endpoint — including static assets (CSS, JS, images). Allow
// anonymous access to static files so the app renders correctly before login.
//
// HINT 1 — Chain .AllowAnonymous() onto app.MapStaticAssets().
// HINT 2 — See solutions/exercise-3/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓
app.MapStaticAssets();
// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();
