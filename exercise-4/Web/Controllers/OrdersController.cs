using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

// ── Exercise 3, TODO 3 ────────────────────────────────────────────────────
// GOAL: Restrict this controller to Admin users so the Web layer enforces
// the privilege requirement before the request ever reaches OrdersApi.
//
// HINT 1 — Change the [Authorize] attribute to restrict by role.
//           Use the Roles property on the Authorize attribute.
// HINT 3 — See solutions/exercise-3/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓
[Authorize] // TODO 3: restrict to Admin role
// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────
public sealed class OrdersController : Controller
{
    private readonly OrdersApiClient _ordersClient;
    private readonly JwtTokenService _tokenService;

    public OrdersController(OrdersApiClient ordersClient, JwtTokenService tokenService)
    {
        _ordersClient = ordersClient;
        _tokenService = tokenService;
    }

    public async Task<IActionResult> Index()
    {
        // Generate a JWT for the current cookie-authenticated user and
        // forward it to the OrdersApi via the typed HttpClient.
        var username = User.Identity!.Name!;
        var roles    = User.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value)
            .ToList();

        var demoUser = new DemoUser(username, string.Empty, roles.AsReadOnly());
        var token    = _tokenService.CreateToken(demoUser);

        _ordersClient.SetToken(token.AccessToken);

        var orders = await _ordersClient.GetAllOrdersAsync();
        return View(orders ?? []);
    }
}
