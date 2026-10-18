using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using OrdersApi.Endpoints;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer              = builder.Configuration["Jwt:Issuer"],
            ValidAudience            = builder.Configuration["Jwt:Audience"],
            IssuerSigningKey         = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(builder.Configuration["Jwt:SigningKey"]!)),
            ValidateIssuer           = true,
            ValidateAudience         = true,
            ValidateIssuerSigningKey = true,
        };
    });

// ── Exercise 4, TODO 1 ────────────────────────────────────────────────────
// GOAL: Define two named authorization policies so endpoints can enforce
// least-privilege access rather than just "authenticated or not".
//   "AdminOnly" — caller must have the "Admin" role claim
//   "ApiRead"   — caller must have a "scope" claim with value "api.read"
//
// HINT 1 — Replace AddAuthorization() with the overload that takes an
//           options lambda, and call options.AddPolicy() twice.
// HINT 2 — Use policy.RequireRole() for role-based checks and
//           policy.RequireClaim() for claim-value checks.
// HINT 3 — Set options.FallbackPolicy inside the same lambda, as in exercise 3.
//           The stub below dropped it, so without it an endpoint that forgets
//           [Authorize] would be anonymous again.
// HINT 4 — See solutions/exercise-4/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓
builder.Services.AddAuthorization(); // ← stub; replace with TODO 1
// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────

var app = builder.Build();

app.MapDefaultEndpoints();

app.UseAuthentication();
app.UseAuthorization();

OrdersEndpoints.Map(app);

app.Run();
