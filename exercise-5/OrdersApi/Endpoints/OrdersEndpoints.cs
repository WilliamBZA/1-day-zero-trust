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

        // TODO 2: Build a ReportsMessage carrying an OBO token and publish it to
        //         Azure Service Bus so the ReportsService can record this audit event.
        //
        // Steps:
        //   1. Call oboTokenService.CreateOboToken(user) to get the OBO JWT string.
        //   2. Create a ReportsMessage with:
        //        EventType  = "OrdersQueried"
        //        QueriedBy  = user.Identity!.Name!
        //        OrderCount = orders.Count()
        //        Timestamp  = DateTime.UtcNow.ToString("o")
        //        OboToken   = the JWT from step 1
        //   3. Serialize it: JsonSerializer.Serialize(reportMsg)
        //   4. Build a ServiceBusMessage:
        //        new ServiceBusMessage(jsonBody) { ContentType = "application/json" }
        //   5. await sender.SendMessageAsync(busMessage)
        //   6. logger.LogInformation("Published ReportsMessage for user={User}", user.Identity!.Name)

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
