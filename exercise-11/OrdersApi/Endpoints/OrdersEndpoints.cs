using System.Security.Claims;
using System.Text.Json;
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
    private static async Task<IEnumerable<Order>> GetAllOrders(
        ClaimsPrincipal user,
        ILoggerFactory loggerFactory,
        ServiceBusSender sender,
        OboTokenService oboTokenService,
        ServiceTokenService serviceTokenService,
        EncryptionService encryptionService)
    {
        var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
        var roles  = user.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value);

        logger.LogInformation("GET /orders — user={User} roles=[{Roles}]",
            user.Identity!.Name, string.Join(", ", roles));

        var orders = OrderStore.All;

        var messageId = Guid.NewGuid().ToString();
        var oboToken  = oboTokenService.CreateOboToken(user);
        var envelope  = new MessageEnvelope
        {
            EventType    = "OrdersQueried",
            QueriedBy    = user.Identity!.Name!,
            OrderCount   = orders.Count(),
            Timestamp    = DateTime.UtcNow.ToString("o"),
            OboToken     = oboToken,
            ServiceToken = serviceTokenService.CreateServiceToken(messageId)
        };

        // ── Exercise 11, TODO 3 ────────────────────────────────────────────────
        // GOAL: Switch from full-body encryption (exercise 10) to field-level
        // encryption. The broker should be able to read EventType and OrderCount
        // for routing without having the encryption key.
        //
        // HINT 1 — Replace the full-body Encrypt call with encryptionService.Redact(envelope).
        //           It returns (keyId, envelopeJson) where the outer envelope is
        //           valid JSON with [Sensitive] fields replaced by EncryptedPayload.
        //           Set ContentType = "application/json" (not octet-stream).
        // HINT 2 — Set busMessage.MessageId = messageId so the broker's MessageId
        //           matches the jti in the service token.
        // HINT 3 — See solutions/exercise-11/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓
        var json = JsonSerializer.Serialize(envelope);
        var (keyId, encrypted) = encryptionService.Encrypt(json);
        var busMessage = new ServiceBusMessage(encrypted)
        {
            ContentType = "application/octet-stream"
        };
        busMessage.ApplicationProperties["x-key-id"] = keyId;
        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────

        await sender.SendMessageAsync(busMessage);
        logger.LogInformation("Published MessageEnvelope for user={User}", user.Identity!.Name);

        return orders;
    }

    [Authorize(Policy = "ApiRead")]
    private static IEnumerable<Order> GetMyOrders(ClaimsPrincipal user, ILoggerFactory loggerFactory)
    {
        var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
        var roles  = user.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value);

        logger.LogInformation("GET /orders/me — user={User} roles=[{Roles}]",
            user.Identity!.Name, string.Join(", ", roles));

        return OrderStore.All.Where(o => o.Owner == user.Identity!.Name);
    }
}
