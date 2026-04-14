using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

[Authorize(Roles = "Admin")]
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
        var token    = _tokenService.GetOrCreateToken(demoUser);

        _ordersClient.SetToken(token.AccessToken);

        var orders = await _ordersClient.GetAllOrdersAsync();
        return View(orders ?? []);
    }
}
