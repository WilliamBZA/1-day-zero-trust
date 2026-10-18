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
    private readonly ProcessingErrorStore     _errors;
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
        ReportStore store,
        ProcessingErrorStore errors)
    {
        _processor        = processor;
        _validationParams = validationParams;
        _store            = store;
        _errors           = errors;

        _processor.ProcessMessageAsync += HandleMessageAsync;
        _processor.ProcessErrorAsync   += ProcessErrorAsync;
    }

    public Task StartAsync(IServiceProvider services)
    {
        _logger = services.GetRequiredService<ILogger<Worker>>();
        return _processor.StartProcessingAsync();
    }

    public Task StopAsync() => _processor.StopProcessingAsync();

    // Maintenance mode — the Audit log's pause button. While paused, messages
    // stay in the queue; resuming delivers them.
    public bool IsPaused { get; private set; }

    public async Task PauseAsync()
    {
        await _processor.StopProcessingAsync();
        IsPaused = true;
    }

    public async Task ResumeAsync()
    {
        await _processor.StartProcessingAsync();
        IsPaused = false;
    }

    // Pre-built: the handler the processor calls. It runs ProcessMessageAsync and then adds
    // the delivery details (message id, broker time, token window) to the entry that method
    // recorded, so the Audit log can follow the message. An exception from ProcessMessageAsync
    // passes straight through to ProcessErrorAsync.
    private async Task HandleMessageAsync(ProcessMessageEventArgs args)
    {
        var before = _store.Count;

        await ProcessMessageAsync(args);

        if (_store.Count == before)
            return;

        var message = args.Message;
        var token   = ReadUserToken(message.Body.ToString());

        _store.Annotate(before, entry => entry with
        {
            MessageId      = message.MessageId,
            Subject        = message.Subject,
            EnqueuedTime   = message.EnqueuedTime,
            ProcessedAt    = DateTimeOffset.UtcNow,
            TokenValidFrom = token is null || token.ValidFrom == DateTime.MinValue ? null : token.ValidFrom,
            TokenValidTo   = token is null || token.ValidTo == DateTime.MinValue ? null : token.ValidTo,
            DeliveryCount  = message.DeliveryCount
        });
    }

    // Reads the user token out of the body on its own, so this wrapper does not depend on
    // anything ProcessMessageAsync declares.
    private static System.IdentityModel.Tokens.Jwt.JwtSecurityToken? ReadUserToken(string body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);

            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (property.Name.Equals("OboToken", StringComparison.OrdinalIgnoreCase) && property.Value.ValueKind == JsonValueKind.String)
                    return new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(property.Value.GetString());
            }
        }
        catch (Exception error) when (error is JsonException or ArgumentException or InvalidOperationException)
        {
        }

        return null;
    }

    private async Task ProcessMessageAsync(ProcessMessageEventArgs args)
    {
        // ── Exercise 5, TODO 3 ────────────────────────────────────────────────
        // GOAL: Validate the OBO token in every message before recording it.
        // A message whose token is forged, expired, or issued for another
        // audience must be dead-lettered, never processed.
        //
        // HINT 1 — Deserialize the body:
        //             var msg = JsonSerializer.Deserialize<ReportsMessage>(
        //                 args.Message.Body.ToString(),
        //                 new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        //           If msg is null, dead-letter with "InvalidBody" and return.
        // HINT 2 — Validate msg.OboToken with
        //             new JwtSecurityTokenHandler().ValidateToken(msg.OboToken, _validationParams, out _)
        //           inside try/catch (SecurityTokenException ex). On failure log a warning,
        //           dead-letter with "InvalidOboToken" (reason ex.Message) and return.
        // HINT 3 — From the returned principal read sub (ClaimTypes.NameIdentifier, falling
        //           back to "sub"), the role claims, and "act". Log
        //           "OBO token valid — sub={Sub} roles=[{Roles}] act={Act}".
        // HINT 4 — Store the entry:
        //             var allClaims = principal.Claims.Select(c => $"{c.Type}={c.Value}").ToList();
        //             _store.Add(new ReportEntry(msg.QueriedBy, msg.OrderCount, msg.Timestamp, allClaims));
        //           then await args.CompleteMessageAsync(args.Message).
        //           You will need usings for System.IdentityModel.Tokens.Jwt and System.Security.Claims.
        // HINT 5 — See solutions/exercise-5/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        throw new NotImplementedException("TODO 3 — implement ProcessMessageAsync");
        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────
    }

    private Task ProcessErrorAsync(ProcessErrorEventArgs args)
    {
        _logger?.LogError(args.Exception,
            "Service Bus processor error — source={Source}", args.ErrorSource);
        _errors.Add(args.Exception);
        return Task.CompletedTask;
    }
}
