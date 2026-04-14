using System.Collections.Concurrent;

namespace Web.Services;

public sealed record IssuedToken
{
	public required string Jti { get; init; }
	public required string Username { get; init; }
	public required string RawToken { get; init; }
	public required DateTime IssuedAt { get; init; }
	public required DateTime ExpiresAt { get; init; }
}

public sealed class IssuedTokenStore
{
	private readonly ConcurrentDictionary<string, IssuedToken> _tokens = new();

	public void Register(IssuedToken token)
	{
		var key = string.IsNullOrEmpty(token.Jti) ? Guid.NewGuid().ToString() : token.Jti;
		_tokens[key] = token with { Jti = key };

		foreach (var k in _tokens.Keys)
			if (_tokens.TryGetValue(k, out var t) && t.ExpiresAt < DateTime.UtcNow)
				_tokens.TryRemove(k, out _);
	}

	public IssuedToken? GetActiveForUser(string username) =>
		_tokens.Values
			.Where(t => t.Username == username && t.ExpiresAt > DateTime.UtcNow)
			.MaxBy(t => t.IssuedAt);

	public IReadOnlyList<IssuedToken> All =>
		[.. _tokens.Values.Where(t => t.ExpiresAt > DateTime.UtcNow).OrderByDescending(t => t.IssuedAt)];
}
