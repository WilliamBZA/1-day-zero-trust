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
		ServiceTokenService serviceTokenService,
		RevokedTokenStore revokedTokenStore)
	{
		var jti = user.FindFirstValue(JwtRegisteredClaimNames.Jti);
		if (revokedTokenStore.IsRevoked(jti!)) return Results.Unauthorized();

		var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
		var roles  = user.Claims
			.Where(c => c.Type == ClaimTypes.Role)
			.Select(c => c.Value);

		logger.LogInformation("GET /orders — user={User} roles=[{Roles}]",
			user.Identity!.Name, string.Join(", ", roles));

		var orders = OrderStore.All;

		var oboToken = oboTokenService.CreateOboToken(user);

		// ── Exercise 9, TODO 2 ────────────────────────────────────────────────
		// GOAL: Generate a message-bound service token and attach it to the
		// message so ReportsService can verify this came from OrdersApi and
		// that the token cannot be transplanted onto a different message.
		//
		// HINT 1 — Generate a messageId: var messageId = Guid.NewGuid().ToString();
		// HINT 2 — Call serviceTokenService.CreateServiceToken(messageId) to get the JWT.
		//           The token embeds messageId as jti and the current time as enqueue_time.
		// HINT 3 — Add ServiceToken: <value> to the ReportsMessage constructor.
		//           You will need to complete TODO 1 first (add the field to the model).
		// HINT 4 — Set busMessage.MessageId = messageId so the broker records the same ID.
		// HINT 5 — See solutions/exercise-9/ for the full implementation.
		//
		// YOUR CODE STARTS HERE ↓
		var reportMsg = new ReportsMessage(
			EventType:  "OrdersQueried",
			QueriedBy:  user.Identity!.Name!,
			OrderCount: orders.Count(),
			Timestamp:  DateTime.UtcNow.ToString("o"),
			OboToken:   oboToken);
		// YOUR CODE ENDS HERE ↑
		// ─────────────────────────────────────────────────────────────────────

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
		var jti = user.FindFirstValue(JwtRegisteredClaimNames.Jti);
		if (revokedTokenStore.IsRevoked(jti!)) return Results.Unauthorized();

		var logger = loggerFactory.CreateLogger("OrdersApi.Orders");
		var roles  = user.Claims
			.Where(c => c.Type == ClaimTypes.Role)
			.Select(c => c.Value);

		logger.LogInformation("GET /orders/me — user={User} roles=[{Roles}]",
			user.Identity!.Name, string.Join(", ", roles));

		return Results.Ok(OrderStore.All.Where(o => o.Owner == user.Identity!.Name));
	}
}
