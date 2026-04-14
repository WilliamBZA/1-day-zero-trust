using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

public sealed class JwtBrowserController : Controller
{
    private readonly JwtTokenService _tokenService;

    public JwtBrowserController(JwtTokenService tokenService) => _tokenService = tokenService;

    [Authorize]
    public IActionResult Index()
    {
        var username = User.Identity!.Name!;
        var roles    = User.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value)
            .ToList();

        var demoUser = new DemoUser(username, string.Empty, roles.AsReadOnly());
        var token    = _tokenService.GetOrCreateToken(demoUser);

        ViewBag.RawToken  = token.AccessToken;
        ViewBag.ExpiresAt = token.ExpiresAtUtc.ToString("yyyy-MM-dd HH:mm:ss");
        return View();
    }
}
