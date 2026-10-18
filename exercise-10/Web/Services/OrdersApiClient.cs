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

    // The Orders page keeps the status and, for a failure, the body, so it can explain what went wrong.
    public async Task<OrdersResult> GetAllOrdersResultAsync(CancellationToken Cancel = default)
    {
        using var Response = await _http.GetAsync("/orders", Cancel);

        if (Response.IsSuccessStatusCode)
            return new OrdersResult((int)Response.StatusCode, await Response.Content.ReadFromJsonAsync<Order[]>(Cancel) ?? [], null);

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

        return new OrdersResult((int)Response.StatusCode, null, Body);
    }

    // Audit log: the Orders API's outbox and the two actions on it.
    public async Task<PublishedEventDto[]> GetEventsAsync(CancellationToken Cancel = default) =>
        await _http.GetFromJsonAsync<PublishedEventDto[]>("/api/events", Cancel) ?? [];

    public Task<HttpResponseMessage> ResendAsync(string Id, CancellationToken Cancel = default) =>
        _http.PostAsync($"/api/events/{Uri.EscapeDataString(Id)}/resend", content: null, Cancel);

    public Task<HttpResponseMessage> SendTestEventAsync(string TestCase, CancellationToken Cancel = default) =>
        _http.PostAsJsonAsync("/api/events/test", new { Case = TestCase }, Cancel);
}

/// <summary>One message the Orders API published (an entry of <c>GET /api/events</c>).</summary>
public sealed record class PublishedEventDto
{
    public required string Id { get; init; }
    public string? MessageId { get; init; }
    public required string Kind { get; init; }
    public required string Actor { get; init; }
    public int? OrderCount { get; init; }
    public required DateTimeOffset PublishedAt { get; init; }
    public string? ContentType { get; init; }
    public required bool IsEmpty { get; init; }
    public required bool IsJson { get; init; }
    public required int BodyLength { get; init; }
    public string? KeyId { get; init; }
    public required bool HasEncryptedPayload { get; init; }
    public required string[] ReadableFields { get; init; }
    public required string[] HiddenFields { get; init; }
    public string? ResendOf { get; init; }
    public DateTimeOffset? OriginalPublishedAt { get; init; }
}
