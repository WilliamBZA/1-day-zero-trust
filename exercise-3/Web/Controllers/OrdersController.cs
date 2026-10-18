using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Models;
using Web.Services;

namespace Web.Controllers;

[Authorize]
public sealed class OrdersController : Controller
{
    private readonly OrdersApiClient _ordersClient;
    private readonly JwtTokenService _tokenService;
    private readonly OutboundHeaderLog _headers;
    private readonly OrdersOutcomeLog _outcomes;

    public OrdersController(
        OrdersApiClient ordersClient,
        JwtTokenService tokenService,
        OutboundHeaderLog headers,
        OrdersOutcomeLog outcomes)
    {
        _ordersClient = ordersClient;
        _tokenService = tokenService;
        _headers      = headers;
        _outcomes     = outcomes;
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

    public Task<IActionResult> Index(CancellationToken Cancel) => ShowAsync(all: true, Cancel);

    public Task<IActionResult> Me(CancellationToken Cancel) => ShowAsync(all: false, Cancel);

    private async Task<IActionResult> ShowAsync(bool all, CancellationToken Cancel)
    {
        AttachToken();

        var username = User.Identity!.Name!;
        var started  = DateTimeOffset.UtcNow;
        OrdersResult result;

        try
        {
            result = all
                ? await _ordersClient.GetAllOrdersResultAsync(Cancel)
                : await _ordersClient.GetMyOrdersResultAsync(Cancel);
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
    private OrdersFailure Explain(string username, OrdersResult result)
    {
        if (result.Status == 401)
        {
            // The outbound handler saw the request leave: was there a bearer header on it?
            if (_headers.Latest is { HasBearer: false })
                return new OrdersFailure(
                    "The Orders API rejected the request (401) · no Authorization header was sent",
                    "The Web app asked for orders without a token. OrdersController.AttachToken must pass the token to the client (TODO 5), and OrdersApiClient.SetToken must put it on the request as a Bearer header (TODO 6).",
                    "Exercise", "Index", "Open TODO 5", "todo-5");

            return new OrdersFailure(
                "The Orders API rejected the request (401) · the token was rejected",
                "A bearer token was sent but the Orders API did not accept it. Check the issuer, audience and signing key in the Orders API's bearer registration (TODO 4) against what the Web app issues.",
                "JwtBrowser", "Index", "Inspect the token");
        }

        if (result.Status == 403)
            return new OrdersFailure(
                $"The Orders API refused {username} (403)",
                "The token was accepted, but the endpoint's policy refused it.",
                "JwtBrowser", "Index", "Inspect the token");

        if (result.Body?.Contains("IAuthenticationService", StringComparison.Ordinal) == true)
            return new OrdersFailure(
                $"The Orders API failed ({result.Status}) · Unable to find the required 'IAuthenticationService' — TODO 4",
                "The Orders API has an authorization policy (TODO 1) but no authentication scheme to build a user from a token. Register JWT bearer authentication (TODO 4), restart the Orders API and reload.",
                "Exercise", "Index", "Open TODO 4", "todo-4");

        return new OrdersFailure(
            $"The Orders API failed ({result.Status}){(result.ExceptionType is null ? "" : " · " + result.ExceptionType)}",
            "The Orders API threw while handling the request. Its own console is where the stack trace is.",
            "Exercise", "Index", "Open the exercise page");
    }
}
