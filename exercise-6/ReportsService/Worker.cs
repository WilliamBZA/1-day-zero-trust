using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json;
using Azure.Messaging.ServiceBus;
using Microsoft.IdentityModel.Tokens;
using ReportsService.Data;

namespace ReportsService;

public class Worker
{
    private readonly ServiceBusProcessor      _processor;
    private readonly TokenValidationParameters _validationParams;
    private readonly ReportStore              _store;
    private          ILogger<Worker>?         _logger;

    // Message shape — mirrors ReportsMessage in OrdersApi (no shared lib needed)
    private sealed record ReportsMessage(
        string EventType,
        string QueriedBy,
        int    OrderCount,
        string Timestamp,
        string OboToken);

    public Worker(
        ServiceBusProcessor processor,
        TokenValidationParameters validationParams,
        ReportStore store)
    {
        _processor        = processor;
        _validationParams = validationParams;
        _store            = store;

        _processor.ProcessMessageAsync += ProcessMessageAsync;
        _processor.ProcessErrorAsync   += ProcessErrorAsync;
    }

    public Task StartAsync(IServiceProvider services)
    {
        _logger = services.GetRequiredService<ILogger<Worker>>();
        return _processor.StartProcessingAsync();
    }

    public Task StopAsync() => _processor.StopProcessingAsync();

    private async Task ProcessMessageAsync(ProcessMessageEventArgs args)
    {
        var msg = JsonSerializer.Deserialize<ReportsMessage>(
            args.Message.Body.ToString(),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

        if (msg is null)
        {
            await args.DeadLetterMessageAsync(args.Message, "InvalidBody");
            return;
        }

        ClaimsPrincipal principal;
        try
        {
            var handler = new JwtSecurityTokenHandler();
            principal = handler.ValidateToken(msg.OboToken, _validationParams, out _);
        }
        catch (SecurityTokenException ex)
        {
            _logger!.LogWarning("OBO token validation failed — {Reason}", ex.Message);
            await args.DeadLetterMessageAsync(args.Message, "InvalidOboToken", ex.Message);
            return;
        }

        var sub   = principal.FindFirstValue(ClaimTypes.NameIdentifier)
                 ?? principal.FindFirstValue(JwtRegisteredClaimNames.Sub);
        var roles = principal.Claims
            .Where(c => c.Type == ClaimTypes.Role)
            .Select(c => c.Value)
            .ToList();
        var act = principal.FindFirstValue("act");

        _logger!.LogInformation(
            "OBO token valid — sub={Sub} roles=[{Roles}] act={Act}",
            sub, string.Join(", ", roles), act);

        var allClaims = principal.Claims
            .Select(c => $"{c.Type}={c.Value}")
            .ToList();

        _store.Add(new ReportEntry(msg.QueriedBy, msg.OrderCount, msg.Timestamp, allClaims));

        await args.CompleteMessageAsync(args.Message);
    }

    private Task ProcessErrorAsync(ProcessErrorEventArgs args)
    {
        _logger?.LogError(args.Exception,
            "Service Bus processor error — source={Source}", args.ErrorSource);
        return Task.CompletedTask;
    }
}
