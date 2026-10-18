using System.Collections.Concurrent;

namespace Web.Services;

public sealed record IssuedToken
{
	public required string Jti { get; init; }
	public required string Username { get; init; }
	public required string RawToken { get; init; }
	public required DateTime IssuedAt { get; init; }
	public required DateTime ExpiresAt { get; init; }

	/// <summary>When the Orders API confirmed the revocation (a 200 to Revoke or to a lock-out); null while the token is live.</summary>
	public DateTime? RevokedAt { get; init; }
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

	/// <summary>
	/// The newest unexpired token that is not known to be revoked. A revoked token stays in
	/// <see cref="All"/> but is never handed out again, so the next request gets a fresh one.
	/// </summary>
	public IssuedToken? GetActiveForUser(string username) =>
		_tokens.Values
			.Where(t => t.Username == username && t.ExpiresAt > DateTime.UtcNow && t.RevokedAt is null)
			.MaxBy(t => t.IssuedAt);

	/// <summary>Marks a token as revoked, once the Orders API has said it is.</summary>
	public void MarkRevoked(string jti)
	{
		if (_tokens.TryGetValue(jti, out var token) && token.RevokedAt is null)
			_tokens[jti] = token with { RevokedAt = DateTime.UtcNow };
	}

	public IReadOnlyList<IssuedToken> All =>
		[.. _tokens.Values.Where(t => t.ExpiresAt > DateTime.UtcNow).OrderByDescending(t => t.IssuedAt)];
}
