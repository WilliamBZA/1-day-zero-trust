using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Web.Models.Auth;
using Web.Models.Configuration;

namespace Web.Services;

public sealed class JwtTokenService
{
    private readonly JwtOptions Options;

    public JwtTokenService(IOptions<JwtOptions> Options)
    {
        this.Options = Options.Value;
    }

    public TokenResponse CreateToken(DemoUser User)
    {
        DateTime Now = DateTime.UtcNow;
        DateTime Expires = Now.AddMinutes(Options.ExpirationMinutes);

        List<Claim> Claims =
        [
            new(JwtRegisteredClaimNames.Sub, User.Username),
            new(JwtRegisteredClaimNames.UniqueName, User.Username),
            new("scope", "api.read")
        ];

        Claims.AddRange(User.Roles.Select(Role => new Claim(ClaimTypes.Role, Role)));

        SigningCredentials Credentials = new(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Options.SigningKey)),
            SecurityAlgorithms.HmacSha256);

        JwtSecurityToken Jwt = new(
            issuer: Options.Issuer,
            audience: Options.Audience,
            claims: Claims,
            notBefore: Now,
            expires: Expires,
            signingCredentials: Credentials);

        return new TokenResponse
        {
            AccessToken = new JwtSecurityTokenHandler().WriteToken(Jwt),
            ExpiresAtUtc = Expires
        };
    }
}
