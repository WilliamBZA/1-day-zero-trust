using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json;
using Azure.Messaging.ServiceBus;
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
            IssuerSigningKeys        = keyStore.AllKeys,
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
builder.Services.AddSingleton<RevokedTokenStore>();
builder.Services.AddSingleton<ServiceTokenService>();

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

// Outbox — everything this API published, newest first. The Audit log in the
// Web app follows each message id to the Reports Service's verdict.
app.MapGet("/api/events", (PublishedEventStore PublishedEvents) => PublishedEvents.All)
.RequireAuthorization("AdminOnly");

// Resend — republish the original body, service token included, under a new
// message id. A token minted for the original message must not be accepted for
// the copy.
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
        ContentType = "application/json",
        Subject     = "resend"
    };

    await Sender.SendMessageAsync(Message);

    return Results.Ok(PublishedEvents.MarkResend(Message.MessageId, Original.MessageId, Original.PublishedAt));
})
.RequireAuthorization("AdminOnly");

// Test events — a message whose service token is wrong on purpose. Each carries
// a fresh, valid user token, so only the service-token check under test can fail.
app.MapPost("/api/events/test", async (
    TestEventRequest Request,
    ClaimsPrincipal User,
    IConfiguration Config,
    OboTokenService OboTokens,
    PublishedEventStore PublishedEvents,
    ServiceBusSender Sender) =>
{
    var MessageId = Guid.NewGuid().ToString();
    var Now       = DateTime.UtcNow;

    var ServiceToken = Request.Case switch
    {
        "forgedSender"     => ServiceTokenScenarios.Create(Config, MessageId, Now, ServiceTokenScenarios.RogueSigningKey),
        "staleSenderToken" => ServiceTokenScenarios.Create(Config, MessageId, Now.AddMinutes(-10), Config["ServiceToken:SigningKey"]!),
        _                  => null
    };

    if (ServiceToken is null)
        return Results.BadRequest(new { error = "Unknown case. Use forgedSender or staleSenderToken." });

    var Body = JsonSerializer.Serialize(new
    {
        EventType  = "TestEvent",
        QueriedBy  = User.Identity!.Name!,
        OrderCount = 0,
        Timestamp  = Now.ToString("o"),
        OboToken   = OboTokens.CreateOboToken(User),
        ServiceToken
    });

    var Message = new ServiceBusMessage(Body)
    {
        MessageId   = MessageId,
        ContentType = "application/json",
        Subject     = $"test:{Request.Case}"
    };

    await Sender.SendMessageAsync(Message);

    return Results.Ok(PublishedEvents.FindByMessageId(MessageId));
})
.RequireAuthorization("AdminOnly");

app.Run();

record RevokeRequest(string Token);
record TestEventRequest(string Case);
