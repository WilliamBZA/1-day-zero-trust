using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;
using Web.Models;
using Web.Services;

namespace Web.Controllers;

// ── Exercise 4, TODO 3 ────────────────────────────────────────────────────
// GOAL: Restrict this controller to Admin users so the Web layer enforces
// the privilege requirement before the request ever reaches OrdersApi.
//
// HINT 1 — Change the [Authorize] attribute to restrict by role.
//           Use the Roles property on the Authorize attribute.
// HINT 2 — See solutions/exercise-4/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓
[Authorize] // TODO 3: restrict to Admin role
// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────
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
        var token    = _tokenService.CreateToken(demoUser);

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
    private static OrdersFailure Explain(string username, OrdersResult result)
    {
        if (result.Status == 403)
            return new OrdersFailure(
                $"The Orders API refused {username} (403) · AdminOnly",
                "The AdminOnly policy in the Orders API refuses this user, and that is the right answer. TODO 3 stops this request in the Web app, before it ever reaches the API: the page you see now is the one that should become an access-denied page.",
                "Exercise", "Index", "Open TODO 3", "todo-3");

        if (result.Status == 500)
        {
            var policy = result.Body is null ? null : Regex.Match(result.Body, "AuthorizationPolicy named: '([^']+)'").Groups[1].Value;

            if (!string.IsNullOrEmpty(policy))
                return new OrdersFailure(
                    $"The Orders API failed (500) · policy '{policy}' not found — TODO 1",
                    $"An endpoint names the policy '{policy}', but the Orders API never defined it. Add the named policies in AddAuthorization (TODO 1), restart the Orders API and reload.",
                    "Exercise", "Index", "Open TODO 1", "todo-1");
        }

        if (result.Status == 401)
            return new OrdersFailure(
                "The Orders API rejected the request (401)",
                "The token the Web app sent was not accepted: it may have expired or been signed with a key the Orders API does not trust.",
                "JwtBrowser", "Index", "Inspect the token");

        return new OrdersFailure(
            $"The Orders API failed ({result.Status}){(result.ExceptionType is null ? "" : " · " + result.ExceptionType)}",
            "The Orders API threw while handling the request. Its own console is where the stack trace is.",
            "Exercise", "Index", "Open the exercise page");
    }
}
