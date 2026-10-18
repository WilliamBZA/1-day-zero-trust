using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Models;
using Web.Services;

namespace Web.Controllers;

[Authorize(Roles = "Admin")]
public sealed class OrdersController : Controller
{
    private readonly OrdersApiClient _ordersClient;
    private readonly JwtTokenService _tokenService;
    private readonly OrdersOutcomeLog _outcomes;

    public OrdersController(OrdersApiClient ordersClient, JwtTokenService tokenService, OrdersOutcomeLog outcomes)
    {
        _ordersClient = ordersClient;
        _tokenService = tokenService;
        _outcomes     = outcomes;
    }

    public async Task<IActionResult> Index(CancellationToken Cancel)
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

        var started = DateTimeOffset.UtcNow;
        OrdersResult result;

        try
        {
            result = await _ordersClient.GetAllOrdersResultAsync(Cancel);
        }
        catch (Exception error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(error))
        {
            _outcomes.Record(username, started, null, null);
            ViewData["Failure"] = new OrdersFailure(
                "Orders API not reachable",
                "The Web app could not reach the Orders API. Check that OrdersApi is running (the Aspire dashboard lists it), then reload.",
                "Exercise", "Index", "Open the exercise page");

            return View(Array.Empty<Order>());
        }

        _outcomes.Record(username, started, result.Status, result.IsSuccess ? null : result.ExceptionType);

        if (result.Orders is not null)
            return View(result.Orders);

        ViewData["Failure"] = Explain(username, result);
        return View(Array.Empty<Order>());
    }

    // Says what the refusal or failure means and where the cause is visible.
    private static OrdersFailure Explain(string username, OrdersResult result) => result switch
    {
        { Status: 401 } => new OrdersFailure(
            "The Orders API rejected the request (401)",
            "The token the Web app sent was not accepted: it may have expired, been revoked, or been signed with a key the Orders API does not trust.",
            "JwtBrowser", "Index", "Inspect the token"),
        { Status: 403 } => new OrdersFailure(
            $"The Orders API refused {username} (403)",
            "The token was accepted, but the AdminOnly policy refused it: only users in the Admin role may list every order.",
            "JwtBrowser", "Index", "Inspect the token"),
        { ExceptionType: "NotImplementedException" } => new OrdersFailure(
            $"The Orders API failed ({result.Status}) · NotImplementedException — TODO 2A",
            "GetAllOrders now publishes with Redact, and EncryptionService.Redact still throws NotImplementedException. Implement TODO 2A, restart the Orders API and reload.",
            "Exercise", "Index", "Open TODO 2A", "todo-2A"),
        _ => new OrdersFailure(
            $"The Orders API failed ({result.Status}){(result.ExceptionType is null ? "" : " · " + result.ExceptionType)}",
            "The Orders API threw while listing orders. It publishes a message for every view, so a wrong Service Bus connection string in OrdersApi/appsettings.json is a common cause.",
            "AuditLog", "Index", "Open the Audit log")
    };
}
