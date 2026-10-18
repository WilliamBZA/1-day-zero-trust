using System.IdentityModel.Tokens.Jwt;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using OrdersApi.Endpoints;
using OrdersApi.Services;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

var keyStore = new KeyStore(builder.Configuration);
builder.Services.AddSingleton(keyStore);

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
	.AddJwtBearer(options =>
	{
		options.TokenValidationParameters = new TokenValidationParameters
		{
			ValidIssuer              = builder.Configuration["Jwt:Issuer"],
			ValidAudience            = builder.Configuration["Jwt:Audience"],
			// ── Exercise 8, TODO 3 ────────────────────────────────────────────
			// GOAL: Replace the single signing key with the full list from
			// KeyStore so any currently trusted key can validate tokens.
			// This enables zero-downtime rotation — old tokens stay valid until
			// their old key is removed from the store.
			//
			// HINT 1 — Replace IssuerSigningKey (singular) with IssuerSigningKeys
			//           (plural) and assign keyStore.AllKeys.
			// HINT 2 — See solutions/exercise-8/ for the full implementation.
			//
			// YOUR CODE STARTS HERE ↓
			IssuerSigningKey         = new SymmetricSecurityKey(
				Encoding.UTF8.GetBytes(builder.Configuration["Jwt:SigningKey"]!)),
			// YOUR CODE ENDS HERE ↑
			// ─────────────────────────────────────────────────────────────────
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

var app = builder.Build();

app.MapDefaultEndpoints();

app.UseAuthentication();
app.UseAuthorization();

OrdersEndpoints.Map(app);

app.MapGet("/api/keys", (KeyStore store) =>
	store.AllKeys.Select(k => new
	{
		id       = k.KeyId,
		alg      = "HS256",
		isActive = k.KeyId == store.ActiveKeyId
	}));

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

app.Run();

record RevokeRequest(string Token);
