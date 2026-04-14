using System.Security.Claims;

namespace OrdersApi.Services;

public class OboTokenService
{
    private readonly IConfiguration _config;

    public OboTokenService(IConfiguration config) => _config = config;

    public string CreateOboToken(ClaimsPrincipal user)
    {
        // TODO 1: Build a 5-minute OBO JWT that carries the original user's identity
        //         to the ReportsService.
        //
        // Steps:
        //   1. Read the signing key from _config["Jwt:SigningKey"]
        //   2. Read the audience from _config["OboToken:Audience"]
        //   3. Read the expiration from _config["OboToken:ExpirationMinutes"]
        //   4. Collect claims from the incoming principal:
        //        - sub  → user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.Identity!.Name
        //        - role → all claims of type ClaimTypes.Role
        //        - act  → "orders-api"  (identifies this service as the actor)
        //   5. Build a JwtSecurityToken with:
        //        issuer    = _config["Jwt:Issuer"]
        //        audience  = OboToken:Audience
        //        claims    = claims from step 4
        //        expires   = DateTime.UtcNow.AddMinutes(ExpirationMinutes)
        //        signingCredentials = new SigningCredentials(
        //            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(signingKey)),
        //            SecurityAlgorithms.HmacSha256)
        //   6. Return new JwtSecurityTokenHandler().WriteToken(jwt)

        throw new NotImplementedException("TODO 1 — implement OBO token generation");
    }
}
