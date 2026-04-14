using System.Collections.Concurrent;
using Microsoft.AspNetCore.WebUtilities;

namespace Web.Services;

public sealed class PasskeyCredential
{
    public required byte[]  CredentialId { get; init; }
    public required byte[]  PublicKey    { get; init; }
    public          uint    SignCount    { get; set;  }
    public required string  Username     { get; init; }
}

public sealed class PasskeyCredentialStore
{
    private readonly ConcurrentDictionary<string, PasskeyCredential> _credentials = new();

    private static string Key(byte[] credentialId) => WebEncoders.Base64UrlEncode(credentialId);

    public void Store(string username, byte[] credentialId, byte[] publicKey, uint signCount)
    {
        _credentials[Key(credentialId)] = new PasskeyCredential
        {
            CredentialId = credentialId,
            PublicKey    = publicKey,
            SignCount    = signCount,
            Username     = username
        };
    }

    public PasskeyCredential? GetByCredentialId(byte[] credentialId)
        => _credentials.GetValueOrDefault(Key(credentialId));

    public PasskeyCredential? GetByCredentialId(string base64UrlId)
        => _credentials.GetValueOrDefault(base64UrlId);

    public bool CredentialExists(byte[] credentialId)
        => _credentials.ContainsKey(Key(credentialId));

    public void UpdateCounter(string base64UrlId, uint newCounter)
    {
        if (_credentials.TryGetValue(base64UrlId, out var cred))
            cred.SignCount = newCounter;
    }
}
