using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using Web.Models.Configuration;

namespace Web.Services;

/// <summary>
/// Mints short-lived probe tokens signed by one specific key, so the Signing keys
/// page can ask the Orders API "would you accept a token signed by this key?".
/// Probes are never registered in <see cref="IssuedTokenStore"/>, so they stay out
/// of the Token ledger.
/// </summary>
public sealed class KeyProbeService
{
	private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(60);

	public string CreateProbe(JwtOptions Options, JwtKeyOptions Key, string Username, IEnumerable<string> Roles)
	{
		var Now = DateTime.UtcNow;

		List<Claim> Claims =
		[
			new(JwtRegisteredClaimNames.Sub, Username),
			new(JwtRegisteredClaimNames.UniqueName, Username),
			new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
			new("scope", "api.read")
		];

		Claims.AddRange(Roles.Select(Role => new Claim(ClaimTypes.Role, Role)));

		var SigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Key.Value)) { KeyId = Key.Id };

		var Token = new JwtSecurityToken(
			issuer:             Options.Issuer,
			audience:           Options.Audience,
			claims:             Claims,
			notBefore:          Now,
			expires:            Now + Lifetime,
			signingCredentials: new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256));

		return new JwtSecurityTokenHandler().WriteToken(Token);
	}
}
