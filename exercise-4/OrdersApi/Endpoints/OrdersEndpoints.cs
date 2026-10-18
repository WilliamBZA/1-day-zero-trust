using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using OrdersApi.Data;

namespace OrdersApi.Endpoints;

public static class OrdersEndpoints
{
    public static void Map(WebApplication app)
    {
        // ── Exercise 4, TODO 2 ────────────────────────────────────────────────────
        // GOAL: Replace the generic [Authorize] with named policies so each
        // endpoint enforces exactly the right level of privilege.
        //
        // HINT 1 — Change [Authorize] to [Authorize(Policy = "AdminOnly")] on
        //           /orders and [Authorize(Policy = "ApiRead")] on /orders/me.
        // HINT 2 — See solutions/exercise-4/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓
        app.MapGet("/orders",    [Authorize] () => OrderStore.All);                                    // TODO 2: apply "AdminOnly"
        app.MapGet("/orders/me", [Authorize] (ClaimsPrincipal user) =>
            OrderStore.All.Where(o => o.Owner == user.Identity!.Name));                                // TODO 2: apply "ApiRead"
        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────────
    }
}
