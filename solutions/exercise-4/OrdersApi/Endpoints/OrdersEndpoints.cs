using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using OrdersApi.Data;

namespace OrdersApi.Endpoints;

public static class OrdersEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/orders",    [Authorize(Policy = "AdminOnly")] () => OrderStore.All);
        app.MapGet("/orders/me", [Authorize(Policy = "ApiRead")]   (ClaimsPrincipal user) =>
            OrderStore.All.Where(o => o.Owner == user.Identity!.Name));
    }
}
