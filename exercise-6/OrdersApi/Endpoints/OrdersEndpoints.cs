using System.IdentityModel.Tokens.Jwt;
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
	private static async Task<IResult> GetAllOrders(
		ClaimsPrincipal user,
		ILoggerFactory loggerFactory,
		ServiceBusSender sender,
		OboTokenService oboTokenService,
		RevokedTokenStore revokedTokenStore)
	{
		// ── Exercise 6, TODO 3a ────────────────────────────────────────────────────
		// GOAL: Reject requests carrying a revoked token before any data is
		// returned. A valid signature is not enough — the token must not have
		// been explicitly invalidated.
		//
		// HINT 1 — Extract the jti claim from the ClaimsPrincipal using
		//           user.FindFirstValue(JwtRegisteredClaimNames.Jti).
		// HINT 2 — Call revokedTokenStore.IsRevoked(jti) and return
		//           Results.Unauthorized() if true. Apply this check in both
		//           GetAllOrders and GetMyOrders.
		// HINT 3 — See solutions/exercise-6/ for the full implementation.
		//
		// YOUR CODE STARTS HERE ↓

		// YOUR CODE ENDS HERE ↑
		// ─────────────────────────────────────────────────────────────────────────

		var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
		var roles  = user.Claims
			.Where(c => c.Type == ClaimTypes.Role)
			.Select(c => c.Value);

		logger.LogInformation("GET /orders — user={User} roles=[{Roles}]",
			user.Identity!.Name, string.Join(", ", roles));

		var orders = OrderStore.All;

		var oboToken = oboTokenService.CreateOboToken(user);
		var reportMsg = new ReportsMessage(
			EventType:  "OrdersQueried",
			QueriedBy:  user.Identity!.Name!,
			OrderCount: orders.Count(),
			Timestamp:  DateTime.UtcNow.ToString("o"),
			OboToken:   oboToken);

		var busMessage = new ServiceBusMessage(JsonSerializer.Serialize(reportMsg))
		{
			ContentType = "application/json"
		};

		await sender.SendMessageAsync(busMessage);
		logger.LogInformation("Published ReportsMessage for user={User}", user.Identity!.Name);

		return Results.Ok(orders);
	}

	[Authorize(Policy = "ApiRead")]
	private static IResult GetMyOrders(
		ClaimsPrincipal user,
		ILoggerFactory loggerFactory,
		RevokedTokenStore revokedTokenStore)
	{
		// ── Exercise 6, TODO 3b ────────────────────────────────────────────────────
		// GOAL: Apply the same revocation check to GET /orders/me. A handler that
		// skips the check lets a revoked token keep reading data.
		//
		// HINT 1 — Same two lines as TODO 3a: read the jti claim, then return
		//           Results.Unauthorized() when revokedTokenStore.IsRevoked(jti).
		// HINT 2 — See solutions/exercise-6/ for the full implementation.
		//
		// YOUR CODE STARTS HERE ↓

		// YOUR CODE ENDS HERE ↑
		// ─────────────────────────────────────────────────────────────────────────

		var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
		var roles  = user.Claims
			.Where(c => c.Type == ClaimTypes.Role)
			.Select(c => c.Value);

		logger.LogInformation("GET /orders/me — user={User} roles=[{Roles}]",
			user.Identity!.Name, string.Join(", ", roles));

		return Results.Ok(OrderStore.All.Where(o => o.Owner == user.Identity!.Name));
	}
}
