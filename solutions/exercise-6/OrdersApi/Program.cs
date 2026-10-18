using System.IdentityModel.Tokens.Jwt;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using OrdersApi.Endpoints;
using OrdersApi.Services;
using AzureServiceBusHelper;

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
		return Results.BadRequest(new { error = "Token has no jti claim — complete TODO 1 first" });

	store.Revoke(parsed.Id, parsed.ValidTo);
	return Results.Ok(new { revoked = parsed.Id, expires = parsed.ValidTo });
})
.RequireAuthorization("AdminOnly");

app.Run();

record RevokeRequest(string Token);
