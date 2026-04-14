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

		var messageId    = Guid.NewGuid().ToString();
		var oboToken     = oboTokenService.CreateOboToken(user);
		var serviceToken = serviceTokenService.CreateServiceToken(messageId);

		var reportMsg = new ReportsMessage(
			EventType:    "OrdersQueried",
			QueriedBy:    user.Identity!.Name!,
			OrderCount:   orders.Count(),
			Timestamp:    DateTime.UtcNow.ToString("o"),
			OboToken:     oboToken,
			ServiceToken: serviceToken);

		var busMessage = new ServiceBusMessage(JsonSerializer.Serialize(reportMsg))
		{
			ContentType = "application/json",
			MessageId   = messageId,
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
