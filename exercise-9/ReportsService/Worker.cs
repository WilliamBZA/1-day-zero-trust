using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json;
using Azure.Messaging.ServiceBus;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using ReportsService.Data;

namespace ReportsService;

public class Worker
{
    private readonly ServiceBusProcessor       _processor;
    private readonly TokenValidationParameters _validationParams;
    private readonly ReportStore               _store;
    private readonly ProcessingErrorStore      _errors;
    private          ILogger<Worker>?          _logger;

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

    // ── Exercise 9, TODO 3A ───────────────────────────────────────────────
    // GOAL: Store the service token validation parameters so they can be used
    // in ProcessMessageAsync to verify the sender identity.
    //
    // HINT 1 — Add: private readonly TokenValidationParameters _serviceTokenParams;
    //         Then assign it from the constructor parameter below.
    // HINT 2 — See solutions/exercise-9/ for the full implementation.
    // ─────────────────────────────────────────────────────────────────────

    // Message shape — mirrors ReportsMessage in OrdersApi (no shared lib needed)
    private sealed record ReportsMessage(
        string EventType,
        string QueriedBy,
        int    OrderCount,
        string Timestamp,
        string OboToken,
        string ServiceToken);

    public Worker(
        ServiceBusProcessor processor,
        TokenValidationParameters validationParams,
        [FromKeyedServices("ServiceToken")] TokenValidationParameters serviceTokenParams,
        ReportStore store,
        ProcessingErrorStore errors)
    {
        _processor        = processor;
        _validationParams = validationParams;
        _store            = store;
        _errors           = errors;

        // ── Exercise 9, TODO 3A (continued) ──────────────────────────────
        // YOUR CODE STARTS HERE ↓ (assign _serviceTokenParams = serviceTokenParams)
        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────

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

        // ── Exercise 9, TODO 3B ───────────────────────────────────────────
        // GOAL: Validate the service token before processing. If invalid,
        // dead-letter the message — a missing or forged service token means
        // we cannot trust who sent this message.
        //
        // STEP 1 — Validate the signature, issuer, and audience:
        //   Call new JwtSecurityTokenHandler().ValidateToken(
        //       msg.ServiceToken, _serviceTokenParams, out _)
        //   inside a try/catch (SecurityTokenException ex).
        //   On failure: dead-letter "InvalidServiceToken".
        //
        // STEP 2 — Verify the message ID binding (prevents token transplanting):
        //   var svcJwt = new JwtSecurityTokenHandler().ReadJwtToken(msg.ServiceToken);
        //   if (svcJwt.Id != args.Message.MessageId) → dead-letter "MessageIdMismatch"
        //
        // STEP 3 — Verify the enqueue_time drift (prevents reuse on a forged message
        //           with the same messageId but sent at a different time):
        //   Parse svcJwt.Claims enqueue_time claim. Compare to args.Message.EnqueuedTime.
        //   If drift > 30 seconds → dead-letter "ServiceTokenEnqueueTimeMismatch"
        //
        // HINT 1 — See solutions/exercise-9/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────

        var principal = await ValidateOboTokenAsync(args, msg.OboToken);
        if (principal is null)
            return;

        var allClaims = principal.Claims
            .Select(c => $"{c.Type}={c.Value}")
            .ToList();

        // Read again on purpose: this tail must not depend on variables the blocks
        // above declare. Feeds the Audit log's token window.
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

    private async Task<ClaimsPrincipal?> ValidateOboTokenAsync(ProcessMessageEventArgs args, string oboToken)
    {
        ClaimsPrincipal principal;
        try
        {
            var handler = new JwtSecurityTokenHandler();
            principal = handler.ValidateToken(oboToken, _validationParams, out _);
        }
        catch (SecurityTokenException ex)
        {
            _logger!.LogWarning("OBO token validation failed — {Reason}", ex.Message);
            await args.DeadLetterMessageAsync(args.Message, "InvalidOboToken", ex.Message);
            return null;
        }

        var parsed      = new JwtSecurityTokenHandler().ReadJwtToken(oboToken);
        var claimTime   = DateTime.Parse(principal.FindFirstValue("enqueue_time")!,
                              null, System.Globalization.DateTimeStyles.RoundtripKind);
        var enqueueTime = args.Message.EnqueuedTime.UtcDateTime;
        var skew        = TimeSpan.FromSeconds(30);

        if (Math.Abs((claimTime - enqueueTime).TotalSeconds) > 30)
        {
            _logger!.LogWarning("Replay detected — enqueue_time claim={Claim} serviceBus={SB}",
                claimTime, enqueueTime);
            await args.DeadLetterMessageAsync(args.Message, "EnqueueTimeMismatch",
                $"claim={claimTime:o} serviceBus={enqueueTime:o}");
            return null;
        }

        if (parsed.ValidTo < enqueueTime.Subtract(skew))
        {
            _logger!.LogWarning("Token was already expired at enqueue time — exp={Exp} enqueued={Enqueued}",
                parsed.ValidTo, enqueueTime);
            await args.DeadLetterMessageAsync(args.Message, "TokenExpiredAtEnqueueTime",
                $"exp={parsed.ValidTo:o} enqueued={enqueueTime:o}");
            return null;
        }

        if (parsed.ValidFrom > enqueueTime.Add(skew))
        {
            _logger!.LogWarning("Token not yet valid at enqueue time — nbf={Nbf} enqueued={Enqueued}",
                parsed.ValidFrom, enqueueTime);
            await args.DeadLetterMessageAsync(args.Message, "TokenNotYetValidAtEnqueueTime",
                $"nbf={parsed.ValidFrom:o} enqueued={enqueueTime:o}");
            return null;
        }

        _logger!.LogInformation(
            "Time-anchored validation passed — enqueued={Enqueued} token valid {From}–{To} deliveryCount={Count}",
            enqueueTime, parsed.ValidFrom, parsed.ValidTo, args.Message.DeliveryCount);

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

        return principal;
    }

    private Task ProcessErrorAsync(ProcessErrorEventArgs args)
    {
        _logger?.LogError(args.Exception,
            "Service Bus processor error — source={Source}", args.ErrorSource);
        _errors.Add(args.Exception);
        return Task.CompletedTask;
    }
}
