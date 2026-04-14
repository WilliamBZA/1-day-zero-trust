using System.Collections.Concurrent;

namespace OrdersApi.Services;

public sealed class RecentTokenStore
{
    private readonly ConcurrentDictionary<string, (string Jti, DateTime Expiry)> _store = new();

    public void Record(string username, string jti, DateTime expiry) =>
        _store[username] = (jti, expiry);

    public bool TryGet(string username, out string jti, out DateTime expiry)
    {
        if (_store.TryGetValue(username, out var entry))
        {
            jti    = entry.Jti;
            expiry = entry.Expiry;
            return true;
        }
        jti    = "";
        expiry = default;
        return false;
    }
}
