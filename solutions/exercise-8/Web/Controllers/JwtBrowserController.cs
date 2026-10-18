using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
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

        // Decoded, not validated: this page only shows what the token says.
        var parsed = new JwtSecurityTokenHandler().ReadJwtToken(token.AccessToken);

        ViewBag.RawToken    = token.AccessToken;
        ViewBag.ExpiresAt   = token.ExpiresAtUtc.ToString("yyyy-MM-dd HH:mm:ss");
        ViewBag.HeaderJson  = Pretty(parsed.Header.SerializeToJson());
        ViewBag.PayloadJson = Pretty(parsed.Payload.SerializeToJson());
        return View();
    }

    private static readonly JsonSerializerOptions Indented = new()
    {
        WriteIndented = true,
        Encoder       = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private static string Pretty(string json) => JsonNode.Parse(json)!.ToJsonString(Indented);
}
