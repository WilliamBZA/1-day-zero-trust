using System.Net;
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

        try
        {
            var orders = await _ordersClient.GetAllOrdersAsync();
            return View(orders ?? []);
        }
        catch (HttpRequestException Error) when (Error.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            // The token was refused: say which key signed it instead of the generic error page.
            ViewData["Rejection"] = new TokenRejection((int)Error.StatusCode!.Value, ViewHelpers.KeyId(token.AccessToken));
            return View(Array.Empty<Models.Order>());
        }
    }
}

/// <summary>What the Orders page shows when the Orders API refuses the user's token.</summary>
public sealed record class TokenRejection(int Status, string? KeyId);
