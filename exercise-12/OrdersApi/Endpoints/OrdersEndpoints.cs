using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Azure.Messaging.ServiceBus;
using Microsoft.AspNetCore.Authorization;
using OrdersApi.Data;
using OrdersApi.Models;
using OrdersApi.Services;
using SecurityHelper;

namespace OrdersApi.Endpoints;

public static class OrdersEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/orders",    GetAllOrders);
        app.MapGet("/orders/me", GetMyOrders);
    }

    [Authorize(Policy = "AdminOnly")]
    [Authorize(Policy = "ServiceCertificate")]
    private static async Task<IResult> GetAllOrders(
        ClaimsPrincipal user,
        ILoggerFactory loggerFactory,
        ServiceBusSender sender,
        OboTokenService oboTokenService,
        EncryptionService encryptionService,
        RevokedTokenStore revokedTokenStore,
        RecentTokenStore recentTokenStore)
    {
        var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
        var jti    = user.FindFirstValue(JwtRegisteredClaimNames.Jti);

        if (revokedTokenStore.IsRevoked(jti!)) return Results.Unauthorized();

        var roles = user.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value);

        logger.LogInformation("GET /orders — user={User} roles=[{Roles}]",
            user.Identity!.Name, string.Join(", ", roles));

        // ── Exercise 13, TODO 2 ────────────────────────────────────────────────
        // GOAL: Record each request's JTI and expiry so the incident endpoint
        // can revoke a user's token by username, without the raw token string.
        //
        // HINT 1 — Read the exp claim with user.FindFirstValue(JwtRegisteredClaimNames.Exp).
        //           Convert from Unix timestamp using DateTimeOffset.FromUnixTimeSeconds.
        //           Call recentTokenStore.Record(username, jti, expiry).
        // HINT 3 — See solutions/exercise-13/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────

        var orders = OrderStore.All;

        var oboToken = oboTokenService.CreateOboToken(user);
        var envelope = new MessageEnvelope
        {
            EventType  = "OrdersQueried",
            QueriedBy  = user.Identity!.Name!,
            OrderCount = orders.Count(),
            Timestamp  = DateTime.UtcNow.ToString("o"),
            OboToken   = oboToken
        };

        var (keyId, envelopeJson) = encryptionService.Redact(envelope);
        var busMessage = new ServiceBusMessage(envelopeJson)
        {
            ContentType = "application/json"
        };
        busMessage.ApplicationProperties["x-key-id"] = keyId;

        await sender.SendMessageAsync(busMessage);
        logger.LogInformation("Published MessageEnvelope for user={User}", user.Identity!.Name);

        return Results.Ok(orders);
    }

    [Authorize(Policy = "ApiRead")]
    [Authorize(Policy = "ServiceCertificate")]
    private static IResult GetMyOrders(
        ClaimsPrincipal user,
        ILoggerFactory loggerFactory,
        RevokedTokenStore revokedTokenStore,
        RecentTokenStore recentTokenStore)
    {
        var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
        var jti    = user.FindFirstValue(JwtRegisteredClaimNames.Jti);

        if (revokedTokenStore.IsRevoked(jti!)) return Results.Unauthorized();

        var roles = user.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value);

        logger.LogInformation("GET /orders/me — user={User} roles=[{Roles}]",
            user.Identity!.Name, string.Join(", ", roles));

        // ── Exercise 13, TODO 2 (continued) ───────────────────────────────────
        // GOAL: Same as GetAllOrders — record the JTI in GetMyOrders too so
        // all authenticated endpoints contribute to the incident store.
        //
        // HINT 1 — Apply the same Record() call from TODO 2 above.
        // HINT 3 — See solutions/exercise-13/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────

        return Results.Ok(OrderStore.All.Where(o => o.Owner == user.Identity!.Name));
    }
}
