using System.Security.Claims;
using OrdersApi.Data;

namespace OrdersApi.Endpoints;

public static class OrdersEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/orders",    () => OrderStore.All);
        app.MapGet("/orders/me", (ClaimsPrincipal user) =>
            OrderStore.All.Where(o => o.Owner == user.Identity!.Name));
    }
}
