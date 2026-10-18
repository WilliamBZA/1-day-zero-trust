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
    private readonly IssuedTokenStore _ledger;
    private readonly OrdersOutcomeLog _outcomes;

    public OrdersController(
        OrdersApiClient ordersClient,
        JwtTokenService tokenService,
        IssuedTokenStore ledger,
        OrdersOutcomeLog outcomes)
    {
        _ordersClient = ordersClient;
        _tokenService = tokenService;
        _ledger       = ledger;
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

        var entry   = _ledger.All.FirstOrDefault(t => t.RawToken == token.AccessToken);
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

        ViewData["Failure"] = Explain(username, result, entry);
        return View(Array.Empty<Order>());
    }

    /// <summary>
    /// Stops handing out the token the user is on, so the next view mints a fresh one. The old
    /// token stays in the ledger with its status.
    /// </summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult NewToken()
    {
        var current = _ledger.GetActiveForUser(User.Identity!.Name!);

        if (current is not null)
            _ledger.Retire(current.Jti);

        return RedirectToAction(nameof(Index));
    }

    // Says what the refusal or failure means and where the cause is visible.
    private static OrdersFailure Explain(string username, OrdersResult result, IssuedToken? entry) => result switch
    {
        { Status: 401 } when entry?.RevokedAt is { } at => new OrdersFailure(
            $"The Orders API rejected your token (401) · revoked at {at:HH:mm:ss}",
            "This token was revoked on the Token ledger. Its signature and expiry are fine, which is exactly why the Orders API has to remember the revocation. Get a new token to carry on.",
            "TokenLedger", "Index", "Open the Token ledger",
            PostAction: "NewToken", PostText: "Get a new token"),
        { Status: 401 } => new OrdersFailure(
            "The Orders API rejected the request (401)",
            "The token the Web app sent was not accepted: it may have expired or been signed with a key the Orders API does not trust.",
            "TokenLedger", "Index", "Open the Token ledger"),
        { Status: 403 } => new OrdersFailure(
            $"The Orders API refused {username} (403)",
            "The token was accepted, but the AdminOnly policy refused it: only users in the Admin role may list every order.",
            "JwtBrowser", "Index", "Inspect the token"),
        { ExceptionType: "NotImplementedException" } => new OrdersFailure(
            $"The Orders API failed ({result.Status}) · NotImplementedException — TODO 2b",
            "GetAllOrders now asks RevokedTokenStore.IsRevoked, which still throws NotImplementedException. Implement TODO 2b, restart the Orders API and reload.",
            "Exercise", "Index", "Open TODO 2b", "todo-2b"),
        _ => new OrdersFailure(
            $"The Orders API failed ({result.Status}){(result.ExceptionType is null ? "" : " · " + result.ExceptionType)}",
            "The Orders API threw while listing orders. It publishes a message for every view, so a wrong Service Bus connection string in OrdersApi/appsettings.json is a common cause.",
            "TokenLedger", "Index", "Open the Token ledger")
    };
}
