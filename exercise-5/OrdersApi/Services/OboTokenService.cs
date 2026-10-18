using System.Security.Claims;

namespace OrdersApi.Services;

public class OboTokenService
{
    private readonly IConfiguration _config;

    public OboTokenService(IConfiguration config) => _config = config;

    public string CreateOboToken(ClaimsPrincipal user)
    {
        // ── Exercise 5, TODO 1 ────────────────────────────────────────────────
        // GOAL: Build a short-lived On-Behalf-Of (OBO) JWT that carries the
        // original user's identity to the ReportsService. The token names this
        // service as the actor and is scoped to the Reports audience, so it
        // cannot be replayed against OrdersApi.
        //
        // HINT 1 — Read Jwt:SigningKey, Jwt:Issuer, OboToken:Audience and
        //           OboToken:ExpirationMinutes from _config.
        // HINT 2 — Build the claims from the incoming principal:
        //             sub  → user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.Identity!.Name
        //             role → one claim per ClaimTypes.Role claim on the user
        //             act  → "orders-api"  (identifies this service as the actor)
        // HINT 3 — Create a JwtSecurityToken with issuer, audience, claims,
        //           expires = DateTime.UtcNow.AddMinutes(ExpirationMinutes) and
        //           new SigningCredentials(new SymmetricSecurityKey(
        //               Encoding.UTF8.GetBytes(signingKey)), SecurityAlgorithms.HmacSha256).
        //           Return new JwtSecurityTokenHandler().WriteToken(jwt).
        //           You will need usings for System.IdentityModel.Tokens.Jwt,
        //           System.Text and Microsoft.IdentityModel.Tokens.
        // HINT 4 — See solutions/exercise-5/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        throw new NotImplementedException("TODO 1 — implement OBO token generation");
        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────
    }
}
