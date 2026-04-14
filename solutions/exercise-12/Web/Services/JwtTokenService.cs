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
    private readonly IssuedTokenStore _issuedTokenStore;

    public JwtTokenService(IOptions<JwtOptions> Options, IssuedTokenStore issuedTokenStore)
    {
        this.Options = Options.Value;
        _issuedTokenStore = issuedTokenStore;
    }

    public TokenResponse CreateToken(DemoUser User)
    {
        DateTime Now     = DateTime.UtcNow;
        DateTime Expires = Now.AddMinutes(Options.ExpirationMinutes);

        List<Claim> Claims =
        [
            new(JwtRegisteredClaimNames.Sub,        User.Username),
            new(JwtRegisteredClaimNames.UniqueName, User.Username),
            new(JwtRegisteredClaimNames.Jti,        Guid.NewGuid().ToString()),
            new("scope", "api.read")
        ];

        Claims.AddRange(User.Roles.Select(Role => new Claim(ClaimTypes.Role, Role)));

        var activeKey  = Options.Keys.First(k => k.IsActive);
        var signingKey = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(activeKey.Value)) { KeyId = activeKey.Id };
        SigningCredentials Credentials = new(signingKey, SecurityAlgorithms.HmacSha256);

        JwtSecurityToken Jwt = new(
            issuer:             Options.Issuer,
            audience:           Options.Audience,
            claims:             Claims,
            notBefore:          Now,
            expires:            Expires,
            signingCredentials: Credentials);

        string RawToken = new JwtSecurityTokenHandler().WriteToken(Jwt);

        _issuedTokenStore.Register(new IssuedToken
        {
            Jti      = Jwt.Id ?? string.Empty,
            Username = User.Username,
            RawToken = RawToken,
            IssuedAt  = Now,
            ExpiresAt = Expires
        });

        return new TokenResponse { AccessToken  = RawToken, ExpiresAtUtc = Expires };
    }

    // Returns the existing active token for the user (simulating a captured token)
    // or issues a new one if none exists.
    public TokenResponse GetOrCreateToken(DemoUser User)
    {
        var existing = _issuedTokenStore.GetActiveForUser(User.Username);
        if (existing is not null)
            return new TokenResponse { AccessToken  = existing.RawToken, ExpiresAtUtc = existing.ExpiresAt };

        return CreateToken(User);
    }
}
