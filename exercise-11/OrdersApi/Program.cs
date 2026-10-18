using System.Text;
using Azure.Messaging.ServiceBus;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using OrdersApi.Endpoints;
using OrdersApi.Services;
using SecurityHelper;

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
// Records everything sent through ServiceBusSender for the Audit log; callers still inject ServiceBusSender.
builder.Services.AddRecordingServiceBusSender();
builder.Services.AddSingleton<OboTokenService>();
builder.Services.AddSingleton<EncryptionService>();
builder.Services.AddSingleton<ServiceTokenService>();

var app = builder.Build();

app.MapDefaultEndpoints();

app.UseAuthentication();
app.UseAuthorization();

OrdersEndpoints.Map(app);

// Outbox — everything this API published, newest first, described the way the broker
// sees it: which fields of the envelope are readable and which are hidden. The Audit log
// in the Web app follows each message id to the Reports Service's verdict.
app.MapGet("/api/events", (PublishedEventStore PublishedEvents) => PublishedEvents.All)
.RequireAuthorization("AdminOnly");

// Resend — republish the original body under a new message id, key id included.
app.MapPost("/api/events/{id}/resend", async (
    string id,
    PublishedEventStore PublishedEvents,
    ServiceBusSender Sender) =>
{
    var Original = PublishedEvents.Find(id);
    if (Original is null)
        return Results.NotFound();

    if (Original.MessageId is null)
        return Results.BadRequest(new { error = "The event has no message id, so a resend cannot be matched to it." });

    var Message = new ServiceBusMessage(Original.Body)
    {
        MessageId   = Guid.NewGuid().ToString(),
        ContentType = Original.ContentType ?? "application/json",
        Subject     = "resend"
    };

    if (Original.KeyId is not null)
        Message.ApplicationProperties["x-key-id"] = Original.KeyId;

    await Sender.SendMessageAsync(Message);

    return Results.Ok(PublishedEvents.MarkResend(Message.MessageId, Original.MessageId, Original.PublishedAt));
})
.RequireAuthorization("AdminOnly");

// Test events — this exercise has none: what matters here is which fields the broker can
// read, and that is visible on every row.
app.MapPost("/api/events/test", (TestEventRequest Request) =>
    Results.BadRequest(new { error = "This exercise has no test events." }))
.RequireAuthorization("AdminOnly");

app.Run();

record TestEventRequest(string Case);
