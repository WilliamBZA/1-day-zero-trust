using System.Collections.Concurrent;

namespace Web.Services;

public sealed record IssuedToken
{
	public required string Jti { get; init; }
	public required string Username { get; init; }
	public required string RawToken { get; init; }
	public required DateTime IssuedAt { get; init; }
	public required DateTime ExpiresAt { get; init; }

	/// <summary>When the Orders API confirmed the revocation (it answered 200 to Revoke); null while the token is live.</summary>
	public DateTime? RevokedAt { get; init; }

	/// <summary>
	/// Set when the user asked for a new token: this one is no longer handed out to the
	/// orders page, but it stays in the ledger with its status.
	/// </summary>
	public bool Retired { get; init; }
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
	/// The newest unexpired token that has not been retired. A revoked one is still returned:
	/// the web app keeps forwarding it, and the 401 that follows is the lesson.
	/// </summary>
	public IssuedToken? GetActiveForUser(string username) =>
		_tokens.Values
			.Where(t => t.Username == username && t.ExpiresAt > DateTime.UtcNow && !t.Retired)
			.MaxBy(t => t.IssuedAt);

	public IssuedToken? Find(string jti) =>
		_tokens.TryGetValue(jti, out var token) ? token : null;

	/// <summary>Marks a token as revoked, once the Orders API has said it is.</summary>
	public void MarkRevoked(string jti)
	{
		if (_tokens.TryGetValue(jti, out var token) && token.RevokedAt is null)
			_tokens[jti] = token with { RevokedAt = DateTime.UtcNow };
	}

	/// <summary>Stops handing a token out; it stays listed.</summary>
	public void Retire(string jti)
	{
		if (_tokens.TryGetValue(jti, out var token))
			_tokens[jti] = token with { Retired = true };
	}

	public IReadOnlyList<IssuedToken> All =>
		[.. _tokens.Values.Where(t => t.ExpiresAt > DateTime.UtcNow).OrderByDescending(t => t.IssuedAt)];
}
