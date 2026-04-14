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

        var expClaim = user.FindFirstValue(JwtRegisteredClaimNames.Exp);
        var expiry   = DateTimeOffset.FromUnixTimeSeconds(long.Parse(expClaim!)).UtcDateTime;
        recentTokenStore.Record(user.Identity!.Name!, jti!, expiry);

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

        var expClaim = user.FindFirstValue(JwtRegisteredClaimNames.Exp);
        var expiry   = DateTimeOffset.FromUnixTimeSeconds(long.Parse(expClaim!)).UtcDateTime;
        recentTokenStore.Record(user.Identity!.Name!, jti!, expiry);

        return Results.Ok(OrderStore.All.Where(o => o.Owner == user.Identity!.Name));
    }
}
