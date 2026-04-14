using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using OrdersApi.Endpoints;
using OrdersApi.Services;
using SecurityHelper;

var builder = WebApplication.CreateBuilder(args);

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
builder.Services.AddSingleton<EncryptionService>();
builder.Services.AddSingleton<ServiceTokenService>();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

OrdersEndpoints.Map(app);

app.Run();
