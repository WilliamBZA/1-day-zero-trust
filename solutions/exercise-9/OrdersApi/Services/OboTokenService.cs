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
            new("enqueue_time", DateTime.UtcNow.ToString("o")),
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
