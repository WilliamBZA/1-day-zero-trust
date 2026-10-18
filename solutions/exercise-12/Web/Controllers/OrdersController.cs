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
    private readonly IncidentLog _incidents;
    private readonly CertificateProbeService _certificates;

    public OrdersController(
        OrdersApiClient ordersClient,
        JwtTokenService tokenService,
        IssuedTokenStore ledger,
        IncidentLog incidents,
        CertificateProbeService certificates)
    {
        _ordersClient = ordersClient;
        _tokenService = tokenService;
        _ledger       = ledger;
        _incidents    = incidents;
        _certificates = certificates;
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
            _incidents.RecordOrders(username, started, null, null);
            ViewData["Failure"] = new OrdersFailure(
                "Orders API not reachable",
                "The Web app could not reach the Orders API. Check that OrdersApi is running (the Aspire dashboard lists it), then reload.",
                "Exercise", "Index", "Open the exercise page");

            return View(Array.Empty<Order>());
        }

        _incidents.RecordOrders(username, started, result.Status, result.IsSuccess ? null : result.ExceptionType);

        if (result.Orders is not null)
            return View(result.Orders);

        ViewData["Failure"] = Explain(username, result, entry);
        return View(Array.Empty<Order>());
    }

    // Says what the refusal or failure means and where the cause is visible.
    private OrdersFailure Explain(string username, OrdersResult result, IssuedToken? entry) => result switch
    {
        { Status: 401 } when entry?.RevokedAt is { } at => new OrdersFailure(
            $"The Orders API rejected your token (401) · revoked at {at:HH:mm:ss}",
            "This app knows the token was revoked, so it stops sending it. Try again and the request carries a new token.",
            "TokenLedger", "Index", "Open the Token ledger"),
        { Status: 401 } => new OrdersFailure(
            "The Orders API rejected the request (401)",
            "The token the Web app sent was not accepted. It may have been revoked outside this app (press Revoke on its ledger row and this app stops sending it), it may have expired, or it may be signed with a key the Orders API no longer trusts.",
            "TokenLedger", "Index", "Open the Token ledger"),
        { Status: 403 } => new OrdersFailure(
            "The Orders API refused this app's client certificate (403)",
            $"The token was accepted, but the Orders API did not accept the certificate this app presented (thumbprint {_certificates.PresentedThumbprint}). Mtls:AllowedThumbprint in OrdersApi/appsettings.json pins a different certificate.",
            "Incident", "Index", "Open Incident response"),
        { ExceptionType: "NotImplementedException" } => new OrdersFailure(
            $"The Orders API failed ({result.Status}) · NotImplementedException — TODO 1",
            "GetAllOrders now records the token in RecentTokenStore (TODO 2), whose Record still throws NotImplementedException. Implement TODO 1, restart the Orders API and reload.",
            "Exercise", "Index", "Open TODO 1", "todo-1"),
        _ => new OrdersFailure(
            $"The Orders API failed ({result.Status}){(result.ExceptionType is null ? "" : " · " + result.ExceptionType)}",
            "The Orders API threw while listing orders. It publishes a message for every view, so a wrong Service Bus connection string in OrdersApi/appsettings.json is a common cause.",
            "TokenLedger", "Index", "Open the Token ledger")
    };
}
