using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace OrdersApi.Services;

/// <summary>
/// Mints OBO tokens that are wrong in one chosen way, for the Audit log's "Send test event"
/// menu. A forged token has the same issuer, audience, subject, roles and actor as a real
/// one; only the signing key is one the Reports Service does not hold.
/// </summary>
public static class OboScenarioTokens
{
	/// <summary>A key the Reports Service does not share. Signatures made with it must not validate.</summary>
	public const string RogueSigningKey = "ThisKeyIsNotSharedWithTheReportsService-0123456789!";

	public static string CreateForged(IConfiguration Config, ClaimsPrincipal User)
	{
		var SigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(RogueSigningKey));

		var Subject = User.FindFirstValue(ClaimTypes.NameIdentifier)
			?? User.Identity!.Name!;

		List<Claim> Claims =
		[
			new(JwtRegisteredClaimNames.Sub, Subject),
			new("act", "orders-api")
		];

		Claims.AddRange(
			User.Claims
				.Where(Claim => Claim.Type == ClaimTypes.Role)
				.Select(Claim => new Claim(ClaimTypes.Role, Claim.Value)));

		var Token = new JwtSecurityToken(
			issuer:             Config["Jwt:Issuer"],
			audience:           Config["OboToken:Audience"],
			claims:             Claims,
			expires:            DateTime.UtcNow.AddMinutes(int.Parse(Config["OboToken:ExpirationMinutes"] ?? "5")),
			signingCredentials: new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256));

		return new JwtSecurityTokenHandler().WriteToken(Token);
	}
}
