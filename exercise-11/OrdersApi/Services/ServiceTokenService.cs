using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace OrdersApi.Services;

public class ServiceTokenService
{
	private readonly IConfiguration _config;

	public ServiceTokenService(IConfiguration config) => _config = config;

	public string CreateServiceToken(string messageId)
	{
		var signingKey = new SymmetricSecurityKey(
			Encoding.UTF8.GetBytes(_config["ServiceToken:SigningKey"]!));

		var issuer = _config["ServiceToken:Issuer"]!;
		var jwt = new JwtSecurityToken(
			issuer:             issuer,
			audience:           _config["ServiceToken:Audience"]!,
			claims:
			[
				new Claim(JwtRegisteredClaimNames.Sub,  issuer),
				new Claim(JwtRegisteredClaimNames.Jti,  messageId),
				new Claim("enqueue_time", DateTime.UtcNow.ToString("O")),
			],
			signingCredentials: new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256));

		return new JwtSecurityTokenHandler().WriteToken(jwt);
	}
}
