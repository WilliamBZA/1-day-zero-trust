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

    // The Orders page keeps the status and, for a failure, the body, so it can explain what went wrong.
    public async Task<OrdersResult> GetAllOrdersResultAsync(CancellationToken Cancel = default)
    {
        using var Response = await _http.GetAsync("/orders", Cancel);

        if (Response.IsSuccessStatusCode)
            return new OrdersResult((int)Response.StatusCode, await Response.Content.ReadFromJsonAsync<Order[]>(Cancel) ?? [], null);

        return new OrdersResult((int)Response.StatusCode, null, await ReadBodyAsync(Response, Cancel));
    }

    // Progress probe: the request carries its own Authorization header, or none at all;
    // the client's default header is left alone.
    public async Task<ProbeResult> ProbeAsync(string? RawToken, string Path, CancellationToken Cancel = default)
    {
        using var Request = new HttpRequestMessage(HttpMethod.Get, Path);

        if (RawToken is not null)
            Request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", RawToken);

        using var Response = await _http.SendAsync(Request, Cancel);

        var Body = Response.IsSuccessStatusCode ? null : await ReadBodyAsync(Response, Cancel);

        return new ProbeResult((int)Response.StatusCode, Body);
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

/// <summary>What the Orders API answered to a probe: the status and, for a failure, the body.</summary>
public sealed record class ProbeResult(int Status, string? Body);
