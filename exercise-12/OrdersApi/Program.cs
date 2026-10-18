using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using AzureServiceBusHelper;
using OrdersApi.Endpoints;
using OrdersApi.Services;
using SecurityHelper;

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

                // ── Exercise 12, TODO 4 ──────────────────────────────────────
                // GOAL: Add optional thumbprint pinning so a specific certificate
                // is enforced after rotation. Leave Mtls:AllowedThumbprint empty
                // in appsettings.json during Phases 1–5; populate it in Phase 6
                // after the new certificate is generated.
                //
                // HINT 1 — Read config["Mtls:AllowedThumbprint"]. If non-empty,
                //           compare it to ctx.ClientCertificate.Thumbprint using
                //           OrdinalIgnoreCase. Call ctx.Fail() if they don't match.
                // HINT 2 — See solutions/exercise-12/ for the full implementation.
                //
                // YOUR CODE STARTS HERE ↓

                // YOUR CODE ENDS HERE ↑
                // ─────────────────────────────────────────────────────────────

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
    // Authenticate both schemes so the JWT's roles and scope survive, and demand
    // the claim that only a validated client certificate produces.
    options.AddPolicy("ServiceCertificate", policy =>
        policy.AddAuthenticationSchemes(
                  CertificateAuthenticationDefaults.AuthenticationScheme,
                  JwtBearerDefaults.AuthenticationScheme)
              .RequireClaim("cert_subject"));
});

builder.Services.AddSingleton<RevokedTokenStore>();
builder.Services.AddSingleton<RecentTokenStore>();
builder.Services.AddSingleton<OboTokenService>();
builder.Services.AddSingleton<EncryptionService>();

builder.Services.AddServiceBusSender(builder.Configuration);

var app = builder.Build();

app.MapDefaultEndpoints();

app.UseAuthentication();
app.UseAuthorization();

OrdersEndpoints.Map(app);

app.MapGet("/api/debug/cert", (HttpContext ctx, IConfiguration config) =>
{
    var cert   = ctx.Connection.ClientCertificate;
    var pinned = config["Mtls:AllowedThumbprint"];
    pinned     = string.IsNullOrWhiteSpace(pinned) ? null : pinned;

    return cert is null
        ? Results.Ok(new { status = "no client certificate", pinnedThumbprint = pinned, pinMatches = false })
        : Results.Ok(new
        {
            subject          = cert.Subject,
            thumbprint       = cert.Thumbprint,
            expires          = cert.NotAfter,
            pinnedThumbprint = pinned,
            pinMatches       = pinned is not null && string.Equals(cert.Thumbprint, pinned, StringComparison.OrdinalIgnoreCase)
        });
});

// Which message-encryption keys this API holds and which one is active; ids only, never values.
app.MapGet("/api/encryption/keys", (EncryptionService encryption) =>
    encryption.KeyIds.Select(id => new { id, isActive = id == encryption.ActiveKeyId }))
.RequireAuthorization("AdminOnly");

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

// ── Exercise 12, TODO 3 ────────────────────────────────────────────────────────
// GOAL: Implement the breach response endpoint. An admin reports a compromised
// username; the endpoint looks up that user's most recent JTI from
// RecentTokenStore and immediately revokes it — no raw token required.
//
// HINT 1 — Call recent.TryGet(req.Username, out var jti, out var expiry).
//           Return 404 if not found; otherwise call revoked.Revoke(jti, expiry)
//           and return 200 with the revoked JTI and username.
// HINT 2 — Keep .RequireAuthorization("AdminOnly") — only admins can trigger
//           an incident response.
// HINT 3 — See solutions/exercise-12/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓
app.MapPost("/api/security/incident",
    (IncidentRequest req, RecentTokenStore recent, RevokedTokenStore revoked) =>
        Results.StatusCode(501))
    .RequireAuthorization("AdminOnly");
// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────────

app.Run();

record RevokeRequest(string Token);
record IncidentRequest(string Username);
