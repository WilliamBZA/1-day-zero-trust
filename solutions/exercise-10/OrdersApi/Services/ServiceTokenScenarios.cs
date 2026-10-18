using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace OrdersApi.Services;

/// <summary>
/// Mints service tokens that are wrong in one chosen way, for the Audit log's
/// "Send test event" menu. Same issuer, audience, subject and claims as
/// <see cref="ServiceTokenService"/>; only the signing key and the send time are chosen by the caller.
/// </summary>
public static class ServiceTokenScenarios
{
	/// <summary>A key the Reports Service does not share. Signatures made with it must not validate.</summary>
	public const string RogueSigningKey = "ThisKeyIsNotSharedWithTheReportsService-0123456789!";

	public static string Create(IConfiguration Config, string MessageId, DateTime EnqueueTime, string SigningKeyValue)
	{
		var SigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SigningKeyValue));
		var Issuer     = Config["ServiceToken:Issuer"]!;

		var Token = new JwtSecurityToken(
			issuer:             Issuer,
			audience:           Config["ServiceToken:Audience"]!,
			claims:
			[
				new Claim(JwtRegisteredClaimNames.Sub, Issuer),
				new Claim(JwtRegisteredClaimNames.Jti, MessageId),
				new Claim("enqueue_time", EnqueueTime.ToString("O"))
			],
			signingCredentials: new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256));

		return new JwtSecurityTokenHandler().WriteToken(Token);
	}
}
