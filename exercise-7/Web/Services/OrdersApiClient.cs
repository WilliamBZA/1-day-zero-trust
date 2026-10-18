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
    public required string MessageId { get; init; }
    public required string Kind { get; init; }
    public required string Actor { get; init; }
    public required int OrderCount { get; init; }
    public required DateTimeOffset PublishedAt { get; init; }
    public string? EnqueueTimeClaim { get; init; }
    public DateTime? TokenValidFrom { get; init; }
    public required DateTime TokenValidTo { get; init; }
    public string? ResendOf { get; init; }
    public DateTimeOffset? OriginalPublishedAt { get; init; }
}
