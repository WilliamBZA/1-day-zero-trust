using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Web.Controllers;

[ApiController]
[Route("api/[controller]")]
public sealed class AuthController : ControllerBase
{
	[HttpGet("me-cookie")]
	[Authorize(AuthenticationSchemes = CookieAuthenticationDefaults.AuthenticationScheme)]
	public IActionResult MeCookie()
	{
		IEnumerable<object> Claims = User.Claims.Select(Claim => new { Claim.Type, Claim.Value });
		string Username = User.FindFirstValue(ClaimTypes.Name) ?? "unknown";

		return Ok(new { Username, Claims });
	}
}
