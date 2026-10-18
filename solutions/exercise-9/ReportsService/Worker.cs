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
    private readonly TokenValidationParameters _serviceTokenParams;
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
        _processor          = processor;
        _validationParams   = validationParams;
        _serviceTokenParams = serviceTokenParams;
        _store              = store;
        _errors             = errors;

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

        try
        {
            new JwtSecurityTokenHandler().ValidateToken(msg.ServiceToken, _serviceTokenParams, out _);
        }
        catch (SecurityTokenException ex)
        {
            _logger!.LogWarning("Service token validation failed — {Reason}", ex.Message);
            await args.DeadLetterMessageAsync(args.Message, "InvalidServiceToken", ex.Message);
            return;
        }

        var svcJwt = new JwtSecurityTokenHandler().ReadJwtToken(msg.ServiceToken);

        if (svcJwt.Id != args.Message.MessageId)
        {
            _logger!.LogWarning("Message ID mismatch — jti={Jti} messageId={Id}",
                svcJwt.Id, args.Message.MessageId);
            await args.DeadLetterMessageAsync(args.Message, "MessageIdMismatch",
                $"jti={svcJwt.Id} messageId={args.Message.MessageId}");
            return;
        }

        var svcEnqueue = DateTime.Parse(
            svcJwt.Claims.First(c => c.Type == "enqueue_time").Value,
            null, System.Globalization.DateTimeStyles.RoundtripKind);

        if (Math.Abs((svcEnqueue - args.Message.EnqueuedTime.UtcDateTime).TotalSeconds) > 30)
        {
            _logger!.LogWarning("Service token enqueue_time mismatch — claim={Claim} serviceBus={SB}",
                svcEnqueue, args.Message.EnqueuedTime);
            await args.DeadLetterMessageAsync(args.Message, "ServiceTokenEnqueueTimeMismatch",
                $"claim={svcEnqueue:o} serviceBus={args.Message.EnqueuedTime.UtcDateTime:o}");
            return;
        }

        _logger!.LogInformation("Service token valid — sender identity confirmed, messageId={Id} bound",
            args.Message.MessageId);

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
