using System.Security.Cryptography;
using System.Text;

namespace ReportsService.Services;

public sealed class EncryptionService
{
    private readonly Dictionary<string, byte[]> _keys;
    private readonly string _activeKeyId;

    public EncryptionService(IConfiguration config)
    {
        var entries = config.GetSection("Encryption:Keys").GetChildren().ToList();
        _keys = entries.ToDictionary(
            e => e["Id"]!,
            e => Convert.FromBase64String(e["Value"]!));
        _activeKeyId = entries.First(e => string.Equals(e["IsActive"], "true", StringComparison.OrdinalIgnoreCase))["Id"]!;
    }

    public (string KeyId, string Ciphertext) Encrypt(string plaintext)
    {
        var key         = _keys[_activeKeyId];
        var plainBytes  = Encoding.UTF8.GetBytes(plaintext);
        var nonce       = new byte[12];
        RandomNumberGenerator.Fill(nonce);
        var cipherBytes = new byte[plainBytes.Length];
        var tag         = new byte[16];
        using var aes   = new AesGcm(key, 16);
        aes.Encrypt(nonce, plainBytes, cipherBytes, tag);
        var result = new byte[12 + 16 + cipherBytes.Length];
        nonce.CopyTo(result, 0);
        tag.CopyTo(result, 12);
        cipherBytes.CopyTo(result, 28);
        return (_activeKeyId, Convert.ToBase64String(result));
    }

    public string Decrypt(string ciphertext, string keyId)
    {
        if (!_keys.TryGetValue(keyId, out var key))
            throw new KeyNotFoundException($"Encryption key '{keyId}' not found.");
        var bytes      = Convert.FromBase64String(ciphertext);
        var nonce      = bytes[..12];
        var tag        = bytes[12..28];
        var cipher     = bytes[28..];
        var plainBytes = new byte[cipher.Length];
        using var aes  = new AesGcm(key, 16);
        aes.Decrypt(nonce, cipher, tag, plainBytes);
        return Encoding.UTF8.GetString(plainBytes);
    }
}
