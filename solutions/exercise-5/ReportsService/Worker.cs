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
        _errors.Add(args.Exception);
        return Task.CompletedTask;
    }
}
