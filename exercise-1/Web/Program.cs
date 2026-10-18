using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Web.Models.Configuration;
using Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

builder.Services.AddControllersWithViews().AddRazorRuntimeCompilation();
builder.Services.Configure<JwtOptions>(builder.Configuration.GetSection(JwtOptions.SectionName));
builder.Services.AddSingleton<DemoUserStore>();
builder.Services.AddSingleton<JwtTokenService>();

// ── Exercise 1, TODO 1 ─────────────────────────────────────────────────────
// GOAL: Register cookie authentication as the default scheme so the browser
// stores an encrypted, tamper-proof session cookie after a successful login.
//
// HINT 1 — Call builder.Services.AddAuthentication() passing
//           CookieAuthenticationDefaults.AuthenticationScheme as the default,
//           then chain .AddCookie() to configure the login/logout paths.
// HINT 2 — The cookie options need LoginPath, LogoutPath, and AccessDeniedPath.
//           Keep the IAuthenticationBuilder that .AddCookie() returns —
//           TODO 3 chains onto it.
// HINT 3 — See solutions/exercise-1/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓

// YOUR CODE ENDS HERE ↑
// ───────────────────────────────────────────────────────────────────────────

// ── Exercise 1, TODO 3 ─────────────────────────────────────────────────────
// GOAL: Chain OpenID Connect onto the authentication builder from TODO 1 so
// the "Continue with single sign-on" button redirects to the Duende demo server.
//
// HINT 1 — Call .AddOpenIdConnect() on the IAuthenticationBuilder returned
//           by .AddCookie(). Config values live in appsettings.json under
//           "OpenId:" (Authority, ClientId, CallbackPath).
// HINT 2 — Set ResponseType = "code", UsePkce = true, SaveTokens = true,
//           GetClaimsFromUserInfoEndpoint = true. Clear the default scopes
//           and add "openid", "profile", "email".
// HINT 3 — See solutions/exercise-1/ for the full implementation.
//
// YOUR CODE chains on the builder from TODO 1 ↑
// ───────────────────────────────────────────────────────────────────────────

var app = builder.Build();

app.MapDefaultEndpoints();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();
