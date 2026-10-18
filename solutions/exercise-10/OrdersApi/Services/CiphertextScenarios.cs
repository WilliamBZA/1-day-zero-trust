using System.Text.Json;

namespace OrdersApi.Services;

/// <summary>
/// Builds the bad message for the Audit log's "Send test event" menu: a complete, valid
/// message encrypted with the pre-built <see cref="EncryptionService.Encrypt"/> and then
/// damaged, so only the decryption can fail.
/// </summary>
public static class CiphertextScenarios
{
	/// <summary>The nonce and the tag come first; the byte flipped is the first byte of the ciphertext after them.</summary>
	private const int FirstCiphertextByte = 12 + 16;

	/// <summary>
	/// The message carries its own user token and, where the sender signs its messages
	/// (a <c>ServiceToken</c> section is configured), a valid service token bound to
	/// <paramref name="MessageId"/>.
	/// </summary>
	public static (string KeyId, string Body) CreateTampered(
		EncryptionService Encryption,
		IConfiguration Config,
		string QueriedBy,
		string OboToken,
		string MessageId)
	{
		Dictionary<string, object> Message = new()
		{
			["EventType"]  = "TestEvent",
			["QueriedBy"]  = QueriedBy,
			["OrderCount"] = 0,
			["Timestamp"]  = DateTime.UtcNow.ToString("o"),
			["OboToken"]   = OboToken
		};

		var ServiceKey = Config["ServiceToken:SigningKey"];

		if (!string.IsNullOrEmpty(ServiceKey))
			Message["ServiceToken"] = ServiceTokenScenarios.Create(Config, MessageId, DateTime.UtcNow, ServiceKey);

		var (KeyId, Ciphertext) = Encryption.Encrypt(JsonSerializer.Serialize(Message));

		var Bytes = Convert.FromBase64String(Ciphertext);
		Bytes[FirstCiphertextByte] ^= 0x01;

		return (KeyId, Convert.ToBase64String(Bytes));
	}
}
