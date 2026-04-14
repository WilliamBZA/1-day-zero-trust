namespace SecurityHelper;

/// <summary>
/// Message envelope sent to Service Bus. Routing fields are plaintext so
/// the broker can inspect and filter on them. Sensitive fields are
/// redacted into <see cref="EncryptedPayload"/> by EncryptionService.Redact.
/// </summary>
public sealed class MessageEnvelope
{
	public string EventType  { get; set; } = "";
	public int    OrderCount { get; set; }
	public string Timestamp  { get; set; } = "";

	[Sensitive] public string? QueriedBy { get; set; }
	[Sensitive] public string? OboToken  { get; set; }

	/// <summary>Encrypted JSON containing the [Sensitive] properties. Filled by Redact, consumed by Restore.</summary>
	public string? EncryptedPayload { get; set; }
}
