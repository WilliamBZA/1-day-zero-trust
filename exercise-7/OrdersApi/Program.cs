using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Azure.Messaging.ServiceBus;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using OrdersApi.Endpoints;
using OrdersApi.Models;
using OrdersApi.Services;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
	.AddJwtBearer(options =>
	{
		options.TokenValidationParameters = new TokenValidationParameters
		{
			ValidIssuer              = builder.Configuration["Jwt:Issuer"],
			ValidAudience            = builder.Configuration["Jwt:Audience"],
			IssuerSigningKey         = new SymmetricSecurityKey(
				Encoding.UTF8.GetBytes(builder.Configuration["Jwt:SigningKey"]!)),
			ValidateIssuer           = true,
			ValidateAudience         = true,
			ValidateIssuerSigningKey = true,
		};
	});

builder.Services.AddAuthorization(options =>
{
	options.FallbackPolicy = new AuthorizationPolicyBuilder()
		.RequireAuthenticatedUser()
		.Build();
	options.AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
	options.AddPolicy("ApiRead",   policy => policy.RequireClaim("scope", "api.read"));
});

builder.Services.AddServiceBusSender(builder.Configuration);
builder.Services.AddSingleton<OboTokenService>();
builder.Services.AddSingleton<RevokedTokenStore>();
builder.Services.AddSingleton<PublishedEventStore>();

var app = builder.Build();

app.MapDefaultEndpoints();

app.UseAuthentication();
app.UseAuthorization();

OrdersEndpoints.Map(app);

app.MapPost("/api/revoke", (RevokeRequest req, RevokedTokenStore store) =>
{
	var handler = new JwtSecurityTokenHandler();
	if (!handler.CanReadToken(req.Token))
		return Results.BadRequest(new { error = "Invalid token format" });

	var parsed = handler.ReadJwtToken(req.Token);

	if (string.IsNullOrEmpty(parsed.Id))
		return Results.BadRequest(new { error = "Token has no jti claim" });

	store.Revoke(parsed.Id, parsed.ValidTo);
	return Results.Ok(new { revoked = parsed.Id, expires = parsed.ValidTo });
})
.RequireAuthorization("AdminOnly");

// Outbox — everything this API published, newest first. The Audit log in the
// Web app follows each message id to the Reports Service's verdict.
app.MapGet("/api/events", (PublishedEventStore PublishedEvents) => PublishedEvents.All)
.RequireAuthorization("AdminOnly");

// Resend — republish the original body (same OBO token) under a new message id.
app.MapPost("/api/events/{id}/resend", async (
	string id,
	ClaimsPrincipal User,
	PublishedEventStore PublishedEvents,
	ServiceBusSender Sender) =>
{
	var Original = PublishedEvents.Find(id);
	if (Original is null)
		return Results.NotFound();

	var Message = new ServiceBusMessage(Original.Body)
	{
		MessageId   = Guid.NewGuid().ToString(),
		ContentType = "application/json",
		Subject     = "resend"
	};

	await Sender.SendMessageAsync(Message);

	return Results.Ok(PublishedEvents.Record(
		Message.MessageId, "resend", User.Identity!.Name!, Original.Body, Original.MessageId, Original.PublishedAt));
})
.RequireAuthorization("AdminOnly");

// Test events — a message whose token is invalid on purpose. Offsets beat the
// token handler's default five-minute clock skew, so wall-clock validation
// cannot mask them.
var TestCases = new Dictionary<string, (TimeSpan NotBefore, TimeSpan Expires)>
{
	["staleToken"] = (TimeSpan.FromMinutes(-11), TimeSpan.FromMinutes(-10)),
	["clockAhead"] = (TimeSpan.FromMinutes(10),  TimeSpan.FromMinutes(11))
};

app.MapPost("/api/events/test", async (
	TestEventRequest Request,
	ClaimsPrincipal User,
	IConfiguration Config,
	PublishedEventStore PublishedEvents,
	ServiceBusSender Sender) =>
{
	if (!TestCases.TryGetValue(Request.Case, out var Window))
		return Results.BadRequest(new { error = "Unknown case. Use staleToken or clockAhead." });

	var Now   = DateTime.UtcNow;
	var Actor = User.Identity!.Name!;
	var Kind  = $"test:{Request.Case}";

	var Token = OboScenarioTokens.Create(
		Config, User, EnqueueTime: Now, NotBefore: Now + Window.NotBefore, Expires: Now + Window.Expires);

	var Body = JsonSerializer.Serialize(new ReportsMessage(
		EventType:  "TestEvent",
		QueriedBy:  Actor,
		OrderCount: 0,
		Timestamp:  Now.ToString("o"),
		OboToken:   Token));

	var Message = new ServiceBusMessage(Body)
	{
		MessageId   = Guid.NewGuid().ToString(),
		ContentType = "application/json",
		Subject     = Kind
	};

	await Sender.SendMessageAsync(Message);

	return Results.Ok(PublishedEvents.Record(Message.MessageId, Kind, Actor, Body));
})
.RequireAuthorization("AdminOnly");

app.Run();

record RevokeRequest(string Token);
record TestEventRequest(string Case);
