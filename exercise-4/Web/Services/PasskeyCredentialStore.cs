using System.Collections.Concurrent;
using Microsoft.AspNetCore.WebUtilities;

namespace Web.Services;

/// <summary>
/// A registered passkey plus the identity it was bound to at enrolment. Login rebuilds the
/// session from this record, so it works for local (password) and federated (SSO) accounts alike.
/// </summary>
public sealed class PasskeyCredential
{
	public required byte[]                CredentialId { get; init; }
	public required byte[]                PublicKey    { get; init; }
	public          uint                  SignCount    { get; set;  }
	public required string                Username     { get; init; }
	public required IReadOnlyList<string> Roles        { get; init; }
}

public sealed class PasskeyCredentialStore
{
	private readonly ConcurrentDictionary<string, PasskeyCredential> Credentials = new();

	private static string Key(byte[] CredentialId) => WebEncoders.Base64UrlEncode(CredentialId);

	private static bool BelongsTo(PasskeyCredential Credential, string Username)
		=> string.Equals(Credential.Username, Username, StringComparison.OrdinalIgnoreCase);

	public void Store(string Username, IReadOnlyList<string> Roles, byte[] CredentialId, byte[] PublicKey, uint SignCount)
	{
		Credentials[Key(CredentialId)] = new PasskeyCredential
		{
			CredentialId = CredentialId,
			PublicKey    = PublicKey,
			SignCount    = SignCount,
			Username     = Username,
			Roles        = Roles
		};
	}

	public PasskeyCredential? GetByCredentialId(byte[] CredentialId)
		=> Credentials.GetValueOrDefault(Key(CredentialId));

	public PasskeyCredential? GetByCredentialId(string Base64UrlId)
		=> Credentials.GetValueOrDefault(Base64UrlId);

	public bool CredentialExists(byte[] CredentialId)
		=> Credentials.ContainsKey(Key(CredentialId));

	/// <summary>Every passkey registered for a user. Drives the post-login enrolment prompt.</summary>
	public IReadOnlyList<PasskeyCredential> GetForUser(string Username)
		=> [.. Credentials.Values.Where(Credential => BelongsTo(Credential, Username))];

	public bool HasCredentials(string Username)
		=> Credentials.Values.Any(Credential => BelongsTo(Credential, Username));

	public void UpdateCounter(string Base64UrlId, uint NewCounter)
	{
		if (Credentials.TryGetValue(Base64UrlId, out PasskeyCredential? Credential))
			Credential.SignCount = NewCounter;
	}
}
