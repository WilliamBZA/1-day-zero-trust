using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using OrdersApi.Endpoints;
using OrdersApi.Services;
using SecurityHelper;
using AzureServiceBusHelper;

var builder = WebApplication.CreateBuilder(args);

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
        options.TokenValidationParameters = new()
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
                var config         = ctx.HttpContext.RequestServices.GetRequiredService<IConfiguration>();
                var allowedSubject = config["Mtls:AllowedSubject"];

                if (!ctx.ClientCertificate.Subject.Contains(
                        allowedSubject!, StringComparison.OrdinalIgnoreCase))
                {
                    ctx.Fail($"Certificate subject '{ctx.ClientCertificate.Subject}' is not trusted.");
                    return Task.CompletedTask;
                }

                var allowedThumbprint = config["Mtls:AllowedThumbprint"];
                if (!string.IsNullOrEmpty(allowedThumbprint) &&
                    !ctx.ClientCertificate.Thumbprint.Equals(
                        allowedThumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    ctx.Fail("Certificate thumbprint is not trusted.");
                    return Task.CompletedTask;
                }

                ctx.Principal = new ClaimsPrincipal(new ClaimsIdentity(
                    [new Claim("cert_subject", ctx.ClientCertificate.Subject)],
                    ctx.Scheme.Name));
                ctx.Success();
                return Task.CompletedTask;
            }
        };
    });

builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
    options.AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
    options.AddPolicy("ApiRead",   policy => policy.RequireClaim("scope", "api.read"));
    options.AddPolicy("ServiceCertificate", policy =>
        policy.AddAuthenticationSchemes(CertificateAuthenticationDefaults.AuthenticationScheme)
              .RequireAuthenticatedUser());
});

builder.Services.AddSingleton<RevokedTokenStore>();
builder.Services.AddSingleton<RecentTokenStore>();
builder.Services.AddSingleton<OboTokenService>();
builder.Services.AddSingleton<EncryptionService>();

builder.Services.AddServiceBusSender(builder.Configuration);

var app = builder.Build();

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

app.MapPost("/api/security/incident",
    (IncidentRequest req, RecentTokenStore recent, RevokedTokenStore revoked) =>
{
    if (!recent.TryGet(req.Username, out var jti, out var expiry))
        return Results.NotFound(new { error = "No recent token on record for user" });

    revoked.Revoke(jti, expiry);
    return Results.Ok(new { revoked = jti, username = req.Username });
})
.RequireAuthorization("AdminOnly");

app.Run();

record RevokeRequest(string Token);
record IncidentRequest(string Username);
