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

    // Revoke keeps the status and, for a failure, the exception type: the Token ledger shows both.
    public async Task<ApiResult> RevokeAsync(string rawToken, CancellationToken Cancel = default)
    {
        using var Response = await _http.PostAsJsonAsync("/api/revoke", new { Token = rawToken }, Cancel);

        return await ReadResultAsync(Response, Cancel);
    }

    // The Check action: sends the token with its own Authorization header (the default header is
    // untouched) and reports what the endpoint answered.
    public async Task<ApiResult> ProbeAsync(string RawToken, string Path, CancellationToken Cancel = default)
    {
        using var Request = new HttpRequestMessage(HttpMethod.Get, Path);
        Request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", RawToken);

        using var Response = await _http.SendAsync(Request, Cancel);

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
