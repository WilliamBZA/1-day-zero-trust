using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Models.Auth;
using Web.Services;

namespace Web.Controllers;

[ApiController]
[Route("api/[controller]")]
public sealed class AuthController : ControllerBase
{
    private readonly DemoUserStore UserStore;
    private readonly JwtTokenService TokenService;

    public AuthController(DemoUserStore UserStore, JwtTokenService TokenService)
    {
        this.UserStore = UserStore;
        this.TokenService = TokenService;
    }

    [HttpPost("token")]
    [AllowAnonymous]
    public IActionResult Token([FromBody] TokenRequest Request)
    {
        if (!ModelState.IsValid)
        {
            return ValidationProblem(ModelState);
        }

        DemoUser? User = UserStore.ValidateCredentials(Request.Username, Request.Password);
        if (User is null)
        {
            return Unauthorized(new { message = "Invalid username or password." });
        }

        TokenResponse Token = TokenService.GetOrCreateToken(User);
        return Ok(Token);
    }

    [HttpGet("me-jwt")]
    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = "ApiRead")]
    public IActionResult MeJwt()
    {
        return Ok(CreateMePayload());
    }

    [HttpGet("me-cookie")]
    [Authorize(AuthenticationSchemes = CookieAuthenticationDefaults.AuthenticationScheme)]
    public IActionResult MeCookie()
    {
        return Ok(CreateMePayload());
    }

    [HttpGet("me")]
    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = "ApiRead")]
    public IActionResult Me()
    {
        return Ok(CreateMePayload());
    }

    private object CreateMePayload()
    {
        IEnumerable<object> Claims = User.Claims.Select(Claim => new { Claim.Type, Claim.Value });
        string Username = User.FindFirstValue(ClaimTypes.Name) ?? User.FindFirstValue("unique_name") ?? "unknown";

        return new
        {
            Username,
            Claims
        };
    }
}
