using System.Security.Claims;
using System.Text.Json;
using Azure.Messaging.ServiceBus;
using Microsoft.AspNetCore.Authorization;
using OrdersApi.Data;
using OrdersApi.Models;
using OrdersApi.Services;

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
        OboTokenService oboTokenService)
    {
        var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
        var roles  = user.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value);

        logger.LogInformation("GET /orders — user={User} roles=[{Roles}]",
            user.Identity!.Name, string.Join(", ", roles));

        var orders = OrderStore.All;

        // ── Exercise 5, TODO 2 ────────────────────────────────────────────────
        // GOAL: Publish an audit message to Azure Service Bus that carries an
        // OBO token, so the ReportsService can record who queried the orders
        // and verify that identity independently.
        //
        // HINT 1 — Call oboTokenService.CreateOboToken(user) to get the OBO JWT.
        // HINT 2 — Create a ReportsMessage with:
        //             EventType  = "OrdersQueried"
        //             QueriedBy  = user.Identity!.Name!
        //             OrderCount = orders.Count()
        //             Timestamp  = DateTime.UtcNow.ToString("o")
        //             OboToken   = the JWT from HINT 1
        // HINT 3 — Serialize it with JsonSerializer.Serialize(reportMsg) and wrap it in
        //           new ServiceBusMessage(json) { ContentType = "application/json" }.
        // HINT 4 — await sender.SendMessageAsync(busMessage), then log
        //           "Published ReportsMessage for user={User}".
        // HINT 5 — See solutions/exercise-5/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────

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
