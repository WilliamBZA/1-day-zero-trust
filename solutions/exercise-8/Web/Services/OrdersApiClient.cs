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

    public Task<HttpResponseMessage> RevokeAsync(string rawToken) =>
        _http.PostAsJsonAsync("/api/revoke", new { Token = rawToken });

    // Signing keys page: which keys the Orders API trusts, and whether it accepts a given token.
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

    // Sends the probe with its own Authorization header; the default header is untouched.
    public async Task<int> ProbeAsync(string RawToken, CancellationToken Cancel = default)
    {
        using var Request = new HttpRequestMessage(HttpMethod.Get, "/orders/me");
        Request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", RawToken);

        using var Response = await _http.SendAsync(Request, Cancel);

        return (int)Response.StatusCode;
    }
}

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
