using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using ReportsService;
using ReportsService.Data;
using ReportsService.Services;

var builder = WebApplication.CreateBuilder(args);

// Report storage
builder.Services.AddSingleton<ReportStore>();
builder.Services.AddSingleton<EncryptionService>();

// OBO token validation parameters (used by Worker to validate incoming tokens)
builder.Services.AddSingleton(new TokenValidationParameters
{
    ValidIssuer              = builder.Configuration["OboToken:Issuer"],
    ValidAudience            = builder.Configuration["OboToken:Audience"],
    IssuerSigningKey         = new SymmetricSecurityKey(
        Encoding.UTF8.GetBytes(builder.Configuration["OboToken:SigningKey"]!)),
    ValidateIssuer           = true,
    ValidateAudience         = true,
    ValidateIssuerSigningKey = true,
    ValidateLifetime         = false,
});

// Service token validation parameters (keyed — used by Worker to verify sender identity)
builder.Services.AddKeyedSingleton("ServiceToken", new TokenValidationParameters
{
    ValidIssuer              = builder.Configuration["ServiceToken:Issuer"],
    ValidAudience            = builder.Configuration["ServiceToken:Audience"],
    IssuerSigningKey         = new SymmetricSecurityKey(
        Encoding.UTF8.GetBytes(builder.Configuration["ServiceToken:SigningKey"]!)),
    ValidateIssuer           = true,
    ValidateAudience         = true,
    ValidateIssuerSigningKey = true,
    ValidateLifetime         = false,
});

builder.Services.AddServiceBusProcessor(builder.Configuration);

builder.Services.AddSingleton<Worker>();

var app = builder.Build();

app.MapGet("/reports", (ReportStore store) => store.All);

// Wire up the Service Bus processor to the Worker when the host starts/stops
app.Lifetime.ApplicationStarted.Register(() =>
{
    var worker = app.Services.GetRequiredService<Worker>();
    _ = worker.StartAsync(app.Services);
});

app.Lifetime.ApplicationStopping.Register(() =>
{
    var worker = app.Services.GetRequiredService<Worker>();
    _ = worker.StopAsync();
});

app.Run();
