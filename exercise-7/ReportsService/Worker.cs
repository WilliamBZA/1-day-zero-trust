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

        // ── Exercise 7, TODO 3 ────────────────────────────────────────────────
        // GOAL: Replace wall-clock lifetime validation with time-anchored
        // validation. The question is "was this token valid when the message
        // was sent?" not "is it valid right now?".
        //
        // HINT 1 — Parse the token with ReadJwtToken (no re-validation).
        //           Read the "enqueue_time" claim (round-trip DateTime format)
        //           and compare to args.Message.EnqueuedTime.UtcDateTime ±30s.
        // HINT 2 — Three dead-letter reasons to implement:
        //           "EnqueueTimeMismatch"         — claim and broker time differ > 30s (replay)
        //           "TokenExpiredAtEnqueueTime"   — token's exp was before EnqueuedTime
        //           "TokenNotYetValidAtEnqueueTime" — token's nbf was after EnqueuedTime
        // HINT 3 — See solutions/exercise-7/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────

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

        // Read again on purpose: this tail must not depend on variables the
        // block above declares. Feeds the Audit log's token window.
        var auditToken = new JwtSecurityTokenHandler().ReadJwtToken(msg.OboToken);

        _store.Add(new ReportEntry(
            msg.QueriedBy,
            msg.OrderCount,
            msg.Timestamp,
            allClaims,
            args.Message.MessageId,
            args.Message.Subject,
            args.Message.EnqueuedTime,
            DateTimeOffset.UtcNow,
            auditToken.ValidFrom == DateTime.MinValue ? null : auditToken.ValidFrom,
            auditToken.ValidTo,
            args.Message.DeliveryCount));

        await args.CompleteMessageAsync(args.Message);
    }

    private Task ProcessErrorAsync(ProcessErrorEventArgs args)
    {
        _logger?.LogError(args.Exception,
            "Service Bus processor error — source={Source}", args.ErrorSource);
        return Task.CompletedTask;
    }
}
