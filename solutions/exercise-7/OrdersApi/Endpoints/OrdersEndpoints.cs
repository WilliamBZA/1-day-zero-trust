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
		RevokedTokenStore revokedTokenStore,
		PublishedEventStore PublishedEvents)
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
		var reportMsg = new ReportsMessage(
			EventType:  "OrdersQueried",
			QueriedBy:  user.Identity!.Name!,
			OrderCount: orders.Count(),
			Timestamp:  DateTime.UtcNow.ToString("o"),
			OboToken:   oboToken);

		var busMessage = new ServiceBusMessage(JsonSerializer.Serialize(reportMsg))
		{
			MessageId   = Guid.NewGuid().ToString(),
			ContentType = "application/json"
		};

		await sender.SendMessageAsync(busMessage);
		PublishedEvents.Record(busMessage.MessageId, "orders", user.Identity!.Name!, busMessage.Body.ToString());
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
