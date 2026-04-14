using System.Collections.Concurrent;

namespace OrdersApi.Services;

// ── Exercise 13, TODO 1 ────────────────────────────────────────────────────────
// GOAL: Implement a store that tracks the most recent JWT JTI and expiry for
// each user. This lets the incident endpoint (TODO 3) revoke a user's active
// token by username alone — no raw token string required.
//
// HINT 1 — Use ConcurrentDictionary<string, (string Jti, DateTime Expiry)>
//           as the backing store. Record() upserts the entry; TryGet() retrieves
//           it using TryGetValue and unpacks the tuple into the out parameters.
// HINT 3 — See solutions/exercise-13/ for the full implementation.
//
// YOUR CODE STARTS HERE ↓
public sealed class RecentTokenStore
{
    public void Record(string username, string jti, DateTime expiry) =>
        throw new NotImplementedException();

    public bool TryGet(string username, out string jti, out DateTime expiry)
    {
        jti    = "";
        expiry = default;
        throw new NotImplementedException();
    }
}
// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────────
