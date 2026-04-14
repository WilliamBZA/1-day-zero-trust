using System.Collections.Concurrent;

namespace OrdersApi.Services;

public sealed class RevokedTokenStore
{
    private readonly ConcurrentDictionary<string, DateTime> _store = new();

    public void Revoke(string jti, DateTime expiry)
    {
        _store[jti] = expiry;
        foreach (var key in _store.Keys.Where(k => _store[k] < DateTime.UtcNow).ToList())
            _store.TryRemove(key, out _);
    }

    public bool IsRevoked(string jti) => _store.ContainsKey(jti);
}
