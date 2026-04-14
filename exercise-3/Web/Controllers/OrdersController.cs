using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

[Authorize]
public sealed class OrdersController : Controller
{
    private readonly OrdersApiClient _ordersClient;
    private readonly JwtTokenService _tokenService;

    public OrdersController(OrdersApiClient ordersClient, JwtTokenService tokenService)
    {
        _ordersClient = ordersClient;
        _tokenService = tokenService;
    }

    private void AttachToken()
    {
        var username = User.Identity!.Name!;
        var roles    = User.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value)
            .ToList();

        var demoUser = new DemoUser(username, string.Empty, roles.AsReadOnly());
        var token    = _tokenService.CreateToken(demoUser);

        // ── Exercise 3, TODO 5 ────────────────────────────────────────────────
        // GOAL: Forward the JWT to OrdersApiClient so every outgoing HTTP
        // request carries the Bearer token. Without this, OrdersApi returns
        // 401 for every call.
        //
        // HINT 1 — Call _ordersClient.SetToken(...) passing token.AccessToken.
        // HINT 2 — See solutions/exercise-3/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────
    }

    public async Task<IActionResult> Index()
    {
        AttachToken();
        var orders = await _ordersClient.GetAllOrdersAsync();
        return View(orders ?? []);
    }

    public async Task<IActionResult> Me()
    {
        AttachToken();
        var orders = await _ordersClient.GetMyOrdersAsync();
        return View(orders ?? []);
    }
}
