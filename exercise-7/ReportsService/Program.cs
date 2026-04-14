using System.Text;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using ReportsService;
using ReportsService.Data;

var builder = WebApplication.CreateBuilder(args);

// Report storage
builder.Services.AddSingleton<ReportStore>();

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
    // ── Exercise 7, TODO 2 ────────────────────────────────────────────────────
    // GOAL: Disable automatic JWT lifetime validation here. The Worker (TODO 3)
    // will perform time-anchored validation against the Service Bus EnqueuedTime
    // instead of the wall clock, so tokens processed after their exp are still
    // accepted — provided they were valid at the moment of sending.
    //
    // HINT 1 — Change the ValidateLifetime property from true to false.
    // HINT 3 — See solutions/exercise-7/ for the full implementation.
    //
    // YOUR CODE STARTS HERE ↓
    ValidateLifetime         = true,  // TODO 2: change to false
    // YOUR CODE ENDS HERE ↑
    // ─────────────────────────────────────────────────────────────────────────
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
