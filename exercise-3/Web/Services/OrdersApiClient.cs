using System.Net.Http.Headers;
using Web.Models;

namespace Web.Services;

public sealed class OrdersApiClient
{
    private readonly HttpClient _http;

    public OrdersApiClient(HttpClient http) => _http = http;

    public void SetToken(string token)
    {
        // ── Exercise 3, TODO 6 ────────────────────────────────────────────────
        // GOAL: Attach the JWT as a Bearer token on all outbound HTTP requests
        // so OrdersApi accepts them. Without this, every request returns 401.
        //
        // HINT 1 — Set _http.DefaultRequestHeaders.Authorization using
        //           the AuthenticationHeaderValue type with scheme "Bearer".
        // HINT 2 — See solutions/exercise-3/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────
    }

    public Task<Order[]?> GetAllOrdersAsync() =>
        _http.GetFromJsonAsync<Order[]>("/orders");

    public Task<Order[]?> GetMyOrdersAsync() =>
        _http.GetFromJsonAsync<Order[]>("/orders/me");

    // The Orders pages keep the status and, for a failure, the body, so they can explain what went wrong.
    public Task<OrdersResult> GetAllOrdersResultAsync(CancellationToken Cancel = default) => FetchAsync("/orders", Cancel);

    public Task<OrdersResult> GetMyOrdersResultAsync(CancellationToken Cancel = default) => FetchAsync("/orders/me", Cancel);

    private async Task<OrdersResult> FetchAsync(string Path, CancellationToken Cancel)
    {
        using var Response = await _http.GetAsync(Path, Cancel);

        if (Response.IsSuccessStatusCode)
            return new OrdersResult((int)Response.StatusCode, await Response.Content.ReadFromJsonAsync<Order[]>(Cancel) ?? [], null);

        return new OrdersResult((int)Response.StatusCode, null, await ReadBodyAsync(Response, Cancel));
    }

    // Progress probe: the request carries its own Authorization header, or none at all, and is
    // flagged so the outbound header log does not mistake it for an Orders view.
    public async Task<ProbeResult> ProbeAsync(string? RawToken, string Path, CancellationToken Cancel = default)
    {
        using var Request = new HttpRequestMessage(HttpMethod.Get, Path);
        Request.Options.Set(OutboundHeaderHandler.ProbeKey, true);

        if (RawToken is not null)
            Request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", RawToken);

        using var Response = await _http.SendAsync(Request, Cancel);

        var Body = Response.IsSuccessStatusCode ? null : await ReadBodyAsync(Response, Cancel);

        return new ProbeResult(
            (int)Response.StatusCode,
            string.Join(", ", Response.Headers.WwwAuthenticate.Select(Value => Value.ToString())),
            Body);
    }

    // The exception type is in the body of a development 500; do not wait on a slow one.
    private static async Task<string?> ReadBodyAsync(HttpResponseMessage Response, CancellationToken Cancel)
    {
        using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
        Limit.CancelAfter(TimeSpan.FromSeconds(6));

        try
        {
            return await Response.Content.ReadAsStringAsync(Limit.Token);
        }
        catch (OperationCanceledException) when (!Cancel.IsCancellationRequested)
        {
            return null;
        }
    }
}

/// <summary>What the Orders API answered to a probe: the status, the challenge it sent and, for a failure, the body.</summary>
public sealed record class ProbeResult(int Status, string? WwwAuthenticate, string? Body);
