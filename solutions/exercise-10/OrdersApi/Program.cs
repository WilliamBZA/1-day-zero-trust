using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.IdentityModel.Tokens;
using OrdersApi.Endpoints;
using OrdersApi.Services;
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
    options.AddPolicy("ServiceCertificate", policy =>
        policy.AddAuthenticationSchemes(CertificateAuthenticationDefaults.AuthenticationScheme)
              .RequireAuthenticatedUser());
});

builder.Services.AddServiceBusSender(builder.Configuration);
builder.Services.AddSingleton<OboTokenService>();
builder.Services.AddSingleton<RevokedTokenStore>();
builder.Services.AddSingleton<EncryptionService>();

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

app.Run();

record RevokeRequest(string Token);
