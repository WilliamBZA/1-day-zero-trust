using System.Net.Http.Headers;
using Web.Models;

namespace Web.Services;

public sealed class OrdersApiClient
{
    private readonly HttpClient _http;

    public OrdersApiClient(HttpClient http) => _http = http;

    public void SetToken(string token)
    {
        _http.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", token);
    }

    public Task<Order[]?> GetAllOrdersAsync() =>
        _http.GetFromJsonAsync<Order[]>("/orders");

    public Task<Order[]?> GetMyOrdersAsync() =>
        _http.GetFromJsonAsync<Order[]>("/orders/me");

    // Revoke keeps the status: the Token ledger marks a token revoked only when the Orders API says it is.
    public async Task<ApiResult> RevokeAsync(string rawToken, CancellationToken Cancel = default)
    {
        using var Response = await _http.PostAsJsonAsync("/api/revoke", new { Token = rawToken }, Cancel);

        return await ReadResultAsync(Response, Cancel);
    }

    // The Orders page keeps the status and, for a failure, the body, so it can explain what went wrong.
    public async Task<OrdersResult> GetAllOrdersResultAsync(CancellationToken Cancel = default)
    {
        using var Response = await _http.GetAsync("/orders", Cancel);

        if (Response.IsSuccessStatusCode)
            return new OrdersResult((int)Response.StatusCode, await Response.Content.ReadFromJsonAsync<Order[]>(Cancel) ?? [], null);

        var Failed = await ReadResultAsync(Response, Cancel);

        return new OrdersResult(Failed.Status, null, Failed.Body);
    }

    // Incident response: names a user and the Orders API revokes that user's most recent token.
    public async Task<LockOutResult> LockOutAsync(string Username, CancellationToken Cancel = default)
    {
        using var Response = await _http.PostAsJsonAsync("/api/security/incident", new { Username }, Cancel);

        if (Response.IsSuccessStatusCode)
        {
            var Body = await Response.Content.ReadFromJsonAsync<LockOutBody>(Cancel);

            return new LockOutResult((int)Response.StatusCode, Body?.Revoked, null);
        }

        var Failed = await ReadResultAsync(Response, Cancel);

        return new LockOutResult(Failed.Status, null, Failed.ExceptionType);
    }

    // Signing keys page: which keys the Orders API trusts.
    public async Task<KeyListResult> GetKeysAsync(CancellationToken Cancel = default)
    {
        try
        {
            using var Response = await _http.GetAsync("/api/keys", Cancel);

            if (!Response.IsSuccessStatusCode)
                return new KeyListResult { Reachable = true, Status = (int)Response.StatusCode };

            var Keys = await Response.Content.ReadFromJsonAsync<ApiKeyDto[]>(Cancel) ?? [];

            return new KeyListResult { Reachable = true, Status = (int)Response.StatusCode, Keys = Keys };
        }
        catch (Exception Error) when (ServiceFailure.IsUnreachable(Error))
        {
            return new KeyListResult { Reachable = false, Error = Error.Message };
        }
    }

    // Message encryption card: the key ids the Orders API holds and which one is active (never the values).
    public async Task<EncryptionKeysResult> GetEncryptionKeysAsync(CancellationToken Cancel = default)
    {
        try
        {
            using var Response = await _http.GetAsync("/api/encryption/keys", Cancel);

            if (!Response.IsSuccessStatusCode)
                return new EncryptionKeysResult { Reachable = true, Status = (int)Response.StatusCode };

            var Keys = await Response.Content.ReadFromJsonAsync<EncryptionKeyDto[]>(Cancel) ?? [];

            return new EncryptionKeysResult { Reachable = true, Status = (int)Response.StatusCode, Keys = Keys };
        }
        catch (Exception Error) when (ServiceFailure.IsUnreachable(Error))
        {
            return new EncryptionKeysResult { Reachable = false, Error = Error.Message };
        }
    }

    // Client certificate card: the certificate the Orders API saw and the thumbprint it has pinned, if any.
    public async Task<CertificateResult> GetCertificateAsync(CancellationToken Cancel = default)
    {
        try
        {
            using var Response = await _http.GetAsync("/api/debug/cert", Cancel);

            if (!Response.IsSuccessStatusCode)
                return new CertificateResult { Reachable = true, Status = (int)Response.StatusCode };

            var Seen = await Response.Content.ReadFromJsonAsync<CertificateDto>(Cancel);

            return new CertificateResult { Reachable = true, Status = (int)Response.StatusCode, Seen = Seen };
        }
        catch (Exception Error) when (ServiceFailure.IsUnreachable(Error))
        {
            return new CertificateResult { Reachable = false, Error = Error.Message };
        }
    }

    // Sends the token with its own Authorization header (the default header is untouched)
    // and reports what the endpoint answered.
    public async Task<ApiResult> ProbeAsync(string RawToken, string Path, CancellationToken Cancel = default)
    {
        using var Request = new HttpRequestMessage(HttpMethod.Get, Path);
        Request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", RawToken);

        using var Response = await _http.SendAsync(Request, Cancel);

        return await ReadResultAsync(Response, Cancel);
    }

    private static async Task<ApiResult> ReadResultAsync(HttpResponseMessage Response, CancellationToken Cancel)
    {
        if (Response.IsSuccessStatusCode)
            return new ApiResult((int)Response.StatusCode, null, null);

        // The exception type is in the body of a development 500; do not wait on a slow one.
        using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
        Limit.CancelAfter(TimeSpan.FromSeconds(6));

        string? Body = null;

        try
        {
            Body = await Response.Content.ReadAsStringAsync(Limit.Token);
        }
        catch (OperationCanceledException) when (!Cancel.IsCancellationRequested)
        {
        }

        return new ApiResult((int)Response.StatusCode, OrdersResult.ExceptionTypeIn(Body), Body);
    }
}

/// <summary>An answer from the Orders API: the status and, for a failure, the exception type and body.</summary>
public sealed record class ApiResult(int Status, string? ExceptionType, string? Body);

/// <summary>
/// What <c>POST /api/security/incident</c> answered. <c>Jti</c> is the token the Orders API
/// revoked (200 only); <c>ExceptionType</c> is read from the body of a failure.
/// </summary>
public sealed record class LockOutResult(int Status, string? Jti, string? ExceptionType);

internal sealed record class LockOutBody(string? Revoked, string? Username);

/// <summary>What <c>GET /api/keys</c> answered: a list, a refusal (status only) or nothing at all.</summary>
public sealed record class KeyListResult
{
    public required bool Reachable { get; init; }
    public int? Status { get; init; }
    public IReadOnlyList<ApiKeyDto> Keys { get; init; } = [];
    public string? Error { get; init; }

    public bool Refused => Reachable && Status is not (>= 200 and < 300);
}

/// <summary>One entry of <c>GET /api/keys</c>.</summary>
public sealed record class ApiKeyDto
{
    public required string Id { get; init; }
    public string? Alg { get; init; }
    public bool IsActive { get; init; }
}

/// <summary>What <c>GET /api/encryption/keys</c> answered: a list, a refusal (status only) or nothing at all.</summary>
public sealed record class EncryptionKeysResult
{
    public required bool Reachable { get; init; }
    public int? Status { get; init; }
    public IReadOnlyList<EncryptionKeyDto> Keys { get; init; } = [];
    public string? Error { get; init; }

    public bool Refused => Reachable && Status is not (>= 200 and < 300);
}

/// <summary>One entry of <c>GET /api/encryption/keys</c>: an id and whether new messages use it.</summary>
public sealed record class EncryptionKeyDto
{
    public required string Id { get; init; }
    public bool IsActive { get; init; }
}

/// <summary>What <c>GET /api/debug/cert</c> answered.</summary>
public sealed record class CertificateResult
{
    public required bool Reachable { get; init; }
    public int? Status { get; init; }
    public CertificateDto? Seen { get; init; }
    public string? Error { get; init; }

    public bool Refused => Reachable && Status is not (>= 200 and < 300);
}

/// <summary>
/// The certificate the Orders API saw (null fields when none was presented) and the thumbprint
/// <c>Mtls:AllowedThumbprint</c> pins, if any.
/// </summary>
public sealed record class CertificateDto
{
    public string? Subject { get; init; }
    public string? Thumbprint { get; init; }
    public DateTimeOffset? Expires { get; init; }
    public string? PinnedThumbprint { get; init; }
    public bool PinMatches { get; init; }
}
