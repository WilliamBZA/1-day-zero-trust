using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace OrdersApi.Services;

/// <summary>
/// Mints OBO tokens whose clock claims are chosen by the caller, for the Audit
/// log's "Send test event" menu. Same issuer, audience, key, subject, actor and
/// roles as <see cref="OboTokenService"/>; only the times differ.
/// </summary>
public static class OboScenarioTokens
{
	public static string Create(
		IConfiguration Config,
		ClaimsPrincipal User,
		DateTime EnqueueTime,
		DateTime NotBefore,
		DateTime Expires)
	{
		var SigningKey = new SymmetricSecurityKey(
			Encoding.UTF8.GetBytes(Config["Jwt:SigningKey"]!));

		var Subject = User.FindFirstValue(ClaimTypes.NameIdentifier)
			?? User.Identity!.Name!;

		List<Claim> Claims =
		[
			new(JwtRegisteredClaimNames.Sub, Subject),
			new("act", "orders-api"),
			new("enqueue_time", EnqueueTime.ToString("o"))
		];

		Claims.AddRange(
			User.Claims
				.Where(Claim => Claim.Type == ClaimTypes.Role)
				.Select(Claim => new Claim(ClaimTypes.Role, Claim.Value)));

		var Token = new JwtSecurityToken(
			issuer:             Config["Jwt:Issuer"],
			audience:           Config["OboToken:Audience"],
			claims:             Claims,
			notBefore:          NotBefore,
			expires:            Expires,
			signingCredentials: new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256));

		return new JwtSecurityTokenHandler().WriteToken(Token);
	}
}
