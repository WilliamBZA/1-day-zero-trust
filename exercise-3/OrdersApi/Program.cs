using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using OrdersApi.Endpoints;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

// ── Exercise 3, TODO 1 ────────────────────────────────────────────────────
// GOAL: Add a FallbackPolicy that requires every endpoint to be accessed by
// an authenticated user. This is the foundation of zero-trust — deny by
// default, grant by explicit policy.
//
// HINT 1 — Call builder.Services.AddAuthorization(options => { ... }).
// HINT 2 — Inside the lambda, set options.FallbackPolicy to a new
//           AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build().
// HINT 3 — See solutions/exercise-3/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓

// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────

// ── Exercise 3, TODO 4 ────────────────────────────────────────────────────
// GOAL: Register JWT Bearer authentication so this API can validate tokens
// issued by the Web application.
//
// HINT 1 — Call builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
//           then chain .AddJwtBearer() and configure TokenValidationParameters.
// HINT 2 — TokenValidationParameters needs ValidIssuer, ValidAudience, and
//           IssuerSigningKey (a SymmetricSecurityKey wrapping the UTF-8 bytes
//           of Jwt:SigningKey). Set ValidateIssuer, ValidateAudience, and
//           ValidateIssuerSigningKey to true.
// HINT 3 — See solutions/exercise-3/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓

// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────

var app = builder.Build();

app.MapDefaultEndpoints();

// ── Exercise 3, TODO 7 ────────────────────────────────────────────────────
// GOAL: Add the authentication and authorization middleware so the
// FallbackPolicy is enforced on incoming requests.
//
// HINT 1 — Call app.UseAuthentication() followed by app.UseAuthorization().
//           Order matters: authentication must run before authorization.
// HINT 2 — The FallbackPolicy requires authentication on every endpoint
//           by default — no [Authorize] attributes needed on individual endpoints.
// HINT 3 — See solutions/exercise-3/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓

// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────

OrdersEndpoints.Map(app);

app.Run();
