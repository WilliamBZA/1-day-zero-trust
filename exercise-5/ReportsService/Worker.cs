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
        // TODO 3: Validate the OBO token and record the report entry.
        //
        // Steps:
        //   1. Deserialize the message body:
        //        var msg = JsonSerializer.Deserialize<ReportsMessage>(
        //            args.Message.Body.ToString(),
        //            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        //      If msg is null → await args.DeadLetterMessageAsync(args.Message, "InvalidBody")
        //
        //   2. Validate the OBO JWT in msg.OboToken using _validationParams:
        //        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
        //        var principal = handler.ValidateToken(msg.OboToken, _validationParams, out _);
        //      Wrap in try/catch(SecurityTokenException). On failure:
        //        _logger!.LogWarning("OBO token validation failed — {Reason}", ex.Message)
        //        await args.DeadLetterMessageAsync(args.Message, "InvalidOboToken", ex.Message)
        //        return
        //
        //   3. Extract claims from principal:
        //        sub   = principal.FindFirstValue(System.Security.Claims.ClaimTypes.NameIdentifier)
        //                ?? principal.FindFirstValue("sub")
        //        roles = principal.Claims.Where(c => c.Type == ClaimTypes.Role).Select(c => c.Value)
        //        act   = principal.FindFirstValue("act")
        //
        //   4. Log success:
        //        _logger!.LogInformation(
        //            "OBO token valid — sub={Sub} roles=[{Roles}] act={Act}",
        //            sub, string.Join(", ", roles), act)
        //
        //   5. Build and store a ReportEntry:
        //        var allClaims = principal.Claims.Select(c => $"{c.Type}={c.Value}").ToList();
        //        _store.Add(new ReportEntry(msg.QueriedBy, msg.OrderCount, msg.Timestamp, allClaims));
        //
        //   6. Complete the message:
        //        await args.CompleteMessageAsync(args.Message)

        throw new NotImplementedException("TODO 3 — implement ProcessMessageAsync");
    }

    private Task ProcessErrorAsync(ProcessErrorEventArgs args)
    {
        _logger?.LogError(args.Exception,
            "Service Bus processor error — source={Source}", args.ErrorSource);
        return Task.CompletedTask;
    }
}
