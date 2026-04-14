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
        // HINT 3 — See solutions/exercise-3/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────
    }

    public Task<Order[]?> GetAllOrdersAsync() =>
        _http.GetFromJsonAsync<Order[]>("/orders");

    public Task<Order[]?> GetMyOrdersAsync() =>
        _http.GetFromJsonAsync<Order[]>("/orders/me");
}
