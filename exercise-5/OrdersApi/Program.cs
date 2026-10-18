using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Azure.Messaging.ServiceBus;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using OrdersApi.Endpoints;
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
// Records everything sent through ServiceBusSender for the Audit log; callers still inject ServiceBusSender.
builder.Services.AddRecordingServiceBusSender();
builder.Services.AddSingleton<OboTokenService>();

var app = builder.Build();

app.MapDefaultEndpoints();

app.UseAuthentication();
app.UseAuthorization();

OrdersEndpoints.Map(app);

// Outbox — everything this API published, newest first. The Audit log in the
// Web app follows each message id to the Reports Service's verdict.
app.MapGet("/api/events", (PublishedEventStore PublishedEvents) => PublishedEvents.All)
.RequireAuthorization("AdminOnly");

// Resend — republish the original body, user token included, under a new message id.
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

// Try on the Orders API — validate a published user token against this API's own
// bearer parameters, in-process, and say why it is or is not accepted. A token minted
// for the Reports Service must not be usable here.
app.MapPost("/api/events/{id}/try-token", (
    string id,
    PublishedEventStore PublishedEvents,
    IOptionsMonitor<JwtBearerOptions> BearerOptions) =>
{
    var Original = PublishedEvents.Find(id);
    if (Original is null)
        return Results.NotFound();

    var Token = PublishedEventStore.ReadUserToken(Original.Body);
    if (string.IsNullOrEmpty(Token))
        return Results.BadRequest(new { error = "The event carries no user token." });

    // The parameters the bearer handler applies to every request, minus the lifetime
    // check: the question is whose token this is, not how old it is.
    var Parameters = BearerOptions.Get(JwtBearerDefaults.AuthenticationScheme).TokenValidationParameters.Clone();
    Parameters.ValidateLifetime = false;

    try
    {
        new JwtSecurityTokenHandler().ValidateToken(Token, Parameters, out _);
        return Results.Ok(new { accepted = true, reason = "Accepted" });
    }
    catch (SecurityTokenInvalidAudienceException)
    {
        var Audience = new JwtSecurityTokenHandler().ReadJwtToken(Token).Audiences.FirstOrDefault();
        return Results.Ok(new { accepted = false, reason = $"audience '{Audience}' is not '{Parameters.ValidAudience}'" });
    }
    catch (SecurityTokenException Error)
    {
        return Results.Ok(new { accepted = false, reason = Error.Message });
    }
})
.RequireAuthorization("AdminOnly");

// Test events — a message whose user token is wrong on purpose.
app.MapPost("/api/events/test", async (
    TestEventRequest Request,
    ClaimsPrincipal User,
    IConfiguration Config,
    PublishedEventStore PublishedEvents,
    ServiceBusSender Sender) =>
{
    if (Request.Case != "forgedUserToken")
        return Results.BadRequest(new { error = "Unknown case. Use forgedUserToken." });

    var MessageId = Guid.NewGuid().ToString();

    var Body = JsonSerializer.Serialize(new
    {
        EventType  = "TestEvent",
        QueriedBy  = User.Identity!.Name!,
        OrderCount = 0,
        Timestamp  = DateTime.UtcNow.ToString("o"),
        OboToken   = OboScenarioTokens.CreateForged(Config, User)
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

record TestEventRequest(string Case);
