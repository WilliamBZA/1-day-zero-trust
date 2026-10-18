using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Azure.Messaging.ServiceBus;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.IdentityModel.Tokens;
using OrdersApi.Endpoints;
using OrdersApi.Services;
using AzureServiceBusHelper;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

builder.WebHost.ConfigureKestrel(serverOptions =>
{
	serverOptions.ConfigureHttpsDefaults(httpsOptions =>
	{
		httpsOptions.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
		httpsOptions.AllowAnyClientCertificate();
	});
});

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
    })
    .AddCertificate(options =>
    {
        options.AllowedCertificateTypes = CertificateTypes.SelfSigned;
        options.Events = new CertificateAuthenticationEvents
        {
            OnCertificateValidated = ctx =>
            {
                var allowed = ctx.HttpContext.RequestServices
                    .GetRequiredService<IConfiguration>()["Mtls:AllowedSubject"];
                if (ctx.ClientCertificate.Subject.Contains(
                        allowed!, StringComparison.OrdinalIgnoreCase))
                {
                    ctx.Principal = new ClaimsPrincipal(new ClaimsIdentity(
                        [new Claim("cert_subject", ctx.ClientCertificate.Subject)],
                        ctx.Scheme.Name));
                    ctx.Success();
                }
                else
                {
                    ctx.Fail($"Certificate subject '{ctx.ClientCertificate.Subject}' is not trusted.");
                }
                return Task.CompletedTask;
            }
        };
    })
    ;

builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
    options.AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
    options.AddPolicy("ApiRead",   policy => policy.RequireClaim("scope", "api.read"));
    // Authenticate both schemes so the JWT's roles and scope survive, and demand
    // the claim that only a validated client certificate produces.
    options.AddPolicy("ServiceCertificate", policy =>
        policy.AddAuthenticationSchemes(
                  CertificateAuthenticationDefaults.AuthenticationScheme,
                  JwtBearerDefaults.AuthenticationScheme)
              .RequireClaim("cert_subject"));
});

builder.Services.AddServiceBusSender(builder.Configuration);
// Records everything sent through ServiceBusSender for the Audit log; callers still inject ServiceBusSender.
builder.Services.AddRecordingServiceBusSender();
builder.Services.AddSingleton<OboTokenService>();
builder.Services.AddSingleton<RevokedTokenStore>();
builder.Services.AddSingleton<EncryptionService>();

var app = builder.Build();

app.MapDefaultEndpoints();

app.UseAuthentication();
app.UseAuthorization();

OrdersEndpoints.Map(app);

app.MapGet("/api/debug/cert", (HttpContext ctx) =>
{
    var cert = ctx.Connection.ClientCertificate;
    return cert is null
        ? Results.Ok(new { status = "no client certificate" })
        : Results.Ok(new { subject = cert.Subject, thumbprint = cert.Thumbprint, expires = cert.NotAfter });
});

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

// Outbox — everything this API published, newest first, described the way the broker
// sees it. The Audit log in the Web app follows each message id to the Reports Service's verdict.
app.MapGet("/api/events", (PublishedEventStore PublishedEvents) => PublishedEvents.All)
.RequireAuthorization("AdminOnly");

// Resend — republish the original body under a new message id, key id included. The
// service token inside it names the original message, so a finished exercise rejects the copy.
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

// Test events — a message that is wrong in one chosen way. The ciphertext case is a
// complete, valid message with one byte of its ciphertext changed and its own valid
// service token, so only the decryption can fail.
app.MapPost("/api/events/test", async (
    TestEventRequest Request,
    ClaimsPrincipal User,
    IConfiguration Config,
    OboTokenService OboTokens,
    EncryptionService Encryption,
    PublishedEventStore PublishedEvents,
    ServiceBusSender Sender) =>
{
    if (Request.Case != "tamperedCiphertext")
        return Results.BadRequest(new { error = "Unknown case. Use tamperedCiphertext." });

    var MessageId = Guid.NewGuid().ToString();

    var (KeyId, Body) = CiphertextScenarios.CreateTampered(
        Encryption, Config, User.Identity!.Name!, OboTokens.CreateOboToken(User), MessageId);

    var Message = new ServiceBusMessage(Body)
    {
        MessageId   = MessageId,
        ContentType = "application/octet-stream",
        Subject     = $"test:{Request.Case}"
    };

    Message.ApplicationProperties["x-key-id"] = KeyId;

    await Sender.SendMessageAsync(Message);

    return Results.Ok(PublishedEvents.FindByMessageId(MessageId));
})
.RequireAuthorization("AdminOnly");

app.Run();

record RevokeRequest(string Token);
record TestEventRequest(string Case);
