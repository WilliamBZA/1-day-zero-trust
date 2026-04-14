using System.Collections.Concurrent;

namespace OrdersApi.Services;

public sealed class RevokedTokenStore
{
    private readonly ConcurrentDictionary<string, DateTime> _store = new();

    // ── Exercise 6, TODO 2a ───────────────────────────────────────────────────
    // GOAL: Persist a revoked token ID so it can be detected on future requests.
    // The store is in-memory; opportunistic pruning keeps it from growing
    // indefinitely.
    //
    // HINT 1 — Assign _store[jti] = expiry, then iterate _store.Keys and call
    //           _store.TryRemove() for any entry whose expiry is in the past.
    // HINT 3 — See solutions/exercise-6/ for the full implementation.
    //
    // YOUR CODE STARTS HERE ↓
    public void Revoke(string jti, DateTime expiry)
    {
        throw new NotImplementedException("TODO 2a — implement Revoke");
    }
    // YOUR CODE ENDS HERE ↑
    // ─────────────────────────────────────────────────────────────────────────

    // ── Exercise 6, TODO 2b ───────────────────────────────────────────────────
    // GOAL: Report whether a given token ID has been revoked.
    //
    // HINT 1 — Check _store.ContainsKey(jti).
    // HINT 3 — See solutions/exercise-6/ for the full implementation.
    //
    // YOUR CODE STARTS HERE ↓
    public bool IsRevoked(string jti)
    {
        throw new NotImplementedException("TODO 2b — implement IsRevoked");
    }
    // YOUR CODE ENDS HERE ↑
    // ─────────────────────────────────────────────────────────────────────────
}
