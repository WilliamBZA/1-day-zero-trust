using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Azure.Messaging.ServiceBus;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using ReportsService.Data;
using SecurityHelper;

namespace ReportsService;

public class Worker
{
    private readonly ServiceBusProcessor       _processor;
    private readonly TokenValidationParameters _validationParams;
    private readonly TokenValidationParameters _serviceTokenParams;
    private readonly ReportStore               _store;
    private readonly EncryptionService         _encryptionService;
    private readonly ProcessingErrorStore      _errors;
    private          ILogger<Worker>?          _logger;

    public Worker(
        ServiceBusProcessor processor,
        TokenValidationParameters validationParams,
        [FromKeyedServices("ServiceToken")] TokenValidationParameters serviceTokenParams,
        ReportStore store,
        EncryptionService encryptionService,
        ProcessingErrorStore errors)
    {
        _processor          = processor;
        _validationParams   = validationParams;
        _serviceTokenParams = serviceTokenParams;
        _store              = store;
        _encryptionService  = encryptionService;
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
        if (!args.Message.ApplicationProperties.TryGetValue("x-key-id", out var k) || k is null)
        {
            _logger!.LogWarning("Message missing x-key-id property");
            await args.DeadLetterMessageAsync(args.Message, "MissingKeyId");
            return;
        }

        // Validate sender identity before decryption
        var rawForServiceToken = JsonSerializer.Deserialize<MessageEnvelope>(
            args.Message.Body.ToString(),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

        if (rawForServiceToken is null)
        {
            await args.DeadLetterMessageAsync(args.Message, "InvalidBody");
            return;
        }

        try
        {
            new JwtSecurityTokenHandler().ValidateToken(
                rawForServiceToken.ServiceToken, _serviceTokenParams, out _);
        }
        catch (SecurityTokenException ex)
        {
            _logger!.LogWarning("Service token validation failed — {Reason}", ex.Message);
            await args.DeadLetterMessageAsync(args.Message, "InvalidServiceToken", ex.Message);
            return;
        }

        var svcJwt = new JwtSecurityTokenHandler().ReadJwtToken(rawForServiceToken.ServiceToken);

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

        // ── Exercise 11, TODO 4 ────────────────────────────────────────────────
        // GOAL: Switch from full-body decryption to partial decryption using
        // Restore. Log both views: what the broker sees (before — QueriedBy is
        // null, EncryptedPayload present) and what the consumer sees (after —
        // all fields restored).
        //
        // HINT 1 — First deserialize the raw body as MessageEnvelope and log
        //           it to show the "broker view" (QueriedBy will be null).
        //           Then call _encryptionService.Restore(body, keyId) in a
        //           try/catch, deserialize the result, and log the "consumer view".
        // HINT 2 — Dead-letter with "DecryptionFailed" on CryptographicException
        //           or KeyNotFoundException; "InvalidBody" if deserialization returns null.
        // HINT 3 — See solutions/exercise-11/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓
        string json;
        try
        {
            json = _encryptionService.Decrypt(args.Message.Body.ToString(), k.ToString()!);
        }
        catch (Exception ex) when (ex is CryptographicException or KeyNotFoundException)
        {
            _logger!.LogWarning("Decryption failed — {Reason}", ex.Message);
            await args.DeadLetterMessageAsync(args.Message, "DecryptionFailed", ex.Message);
            return;
        }

        var msg = JsonSerializer.Deserialize<MessageEnvelope>(
            json,
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

        if (msg is null)
        {
            await args.DeadLetterMessageAsync(args.Message, "InvalidBody");
            return;
        }
        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────

        var principal = await ValidateOboTokenAsync(args, msg.OboToken);
        if (principal is null)
            return;

        var allClaims = principal.Claims
            .Select(c => $"{c.Type}={c.Value}")
            .ToList();

        // Read again on purpose: this tail must not depend on variables the block above
        // declares. Feeds the Audit log's delivery details.
        var auditToken = new JwtSecurityTokenHandler().ReadJwtToken(msg.OboToken!);
        var auditKeyId = args.Message.ApplicationProperties.TryGetValue("x-key-id", out var auditKey)
            ? auditKey?.ToString()
            : null;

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
            args.Message.DeliveryCount,
            auditKeyId));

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
