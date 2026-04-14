using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace OrdersApi.Services;

public class OboTokenService
{
    private readonly IConfiguration _config;

    public OboTokenService(IConfiguration config) => _config = config;

    public string CreateOboToken(ClaimsPrincipal user)
    {
        var signingKey = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(_config["Jwt:SigningKey"]!));
        var audience          = _config["OboToken:Audience"]!;
        var expirationMinutes = int.Parse(_config["OboToken:ExpirationMinutes"] ?? "5");

        var sub = user.FindFirstValue(ClaimTypes.NameIdentifier)
               ?? user.Identity!.Name!;

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, sub),
            new("act", "orders-api"),
            // ── Exercise 7, TODO 1 ────────────────────────────────────────────────
            // GOAL: Embed the current timestamp inside the signed OBO token so
            // the Worker can verify the token was valid when the message was sent
            // (not just when it is processed), and detect replayed tokens.
            //
            // HINT 1 — Add a Claim with type "enqueue_time" and the current UTC
            //           time formatted as a round-trip string ("o" format).
            // HINT 3 — See solutions/exercise-7/ for the full implementation.
            //
            // YOUR CODE STARTS HERE ↓
            // TODO 1: add enqueue_time claim here
            // YOUR CODE ENDS HERE ↑
            // ─────────────────────────────────────────────────────────────────────
        };

        claims.AddRange(
            user.Claims
                .Where(c => c.Type == ClaimTypes.Role)
                .Select(c => new Claim(ClaimTypes.Role, c.Value)));

        var jwt = new JwtSecurityToken(
            issuer:             _config["Jwt:Issuer"],
            audience:           audience,
            claims:             claims,
            expires:            DateTime.UtcNow.AddMinutes(expirationMinutes),
            signingCredentials: new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256));

        return new JwtSecurityTokenHandler().WriteToken(jwt);
    }
}
