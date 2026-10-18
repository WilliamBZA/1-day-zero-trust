using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;

namespace SecurityHelper;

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
		var key        = _keys[_activeKeyId];
		var plainBytes = Encoding.UTF8.GetBytes(plaintext);
		var nonce      = new byte[12];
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

	public (string KeyId, string RedactedJson) Redact<T>(T message)
	{
		var json = JsonSerializer.Serialize(message);
		var dict = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;

		var sensitiveKeys = typeof(T).GetProperties()
			.Where(p => p.GetCustomAttribute<SensitiveAttribute>() != null)
			.Select(p => p.Name)
			.ToHashSet();

		var sensitive = dict
			.Where(kv => sensitiveKeys.Contains(kv.Key))
			.ToDictionary(kv => kv.Key, kv => kv.Value);

		foreach (var key in sensitiveKeys)
			dict[key] = JsonSerializer.SerializeToElement((object?)null);

		// ── Exercise 11, TODO 2A ────────────────────────────────────────────────
		// GOAL: Call Encrypt() with the serialized sensitive dict. Store the
		//       returned ciphertext in dict["EncryptedPayload"] and return
		//       (keyId, JsonSerializer.Serialize(dict)).
		//
		// HINT 1 — var (keyId, ciphertext) = Encrypt(JsonSerializer.Serialize(sensitive));
		//           dict["EncryptedPayload"] = JsonSerializer.SerializeToElement(ciphertext);
		// HINT 2 — See solutions/exercise-11/SecurityHelper for the full implementation.
		//
		// YOUR CODE STARTS HERE ↓
		throw new NotImplementedException();
		// YOUR CODE ENDS HERE ↑
		// ─────────────────────────────────────────────────────────────────────
	}

	public string Restore(string envelopeJson, string keyId)
	{
		var dict       = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(envelopeJson)!;
		var ciphertext = dict["EncryptedPayload"].GetString()!;
		dict.Remove("EncryptedPayload");

		// ── Exercise 11, TODO 2B ────────────────────────────────────────────────
		// GOAL: Call Decrypt(ciphertext, keyId), deserialize the result back to a
		//       Dictionary<string, JsonElement>, merge each entry into dict, and
		//       return JsonSerializer.Serialize(dict).
		//
		// HINT 1 — var sensitive = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
		//               Decrypt(ciphertext, keyId))!; then foreach (var kv in sensitive) dict[kv.Key] = kv.Value;
		// HINT 2 — See solutions/exercise-11/SecurityHelper for the full implementation.
		//
		// YOUR CODE STARTS HERE ↓
		throw new NotImplementedException();
		// YOUR CODE ENDS HERE ↑
		// ─────────────────────────────────────────────────────────────────────
	}
}
