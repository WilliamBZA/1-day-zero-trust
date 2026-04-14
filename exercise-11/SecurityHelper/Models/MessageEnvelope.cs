namespace SecurityHelper;

/// <summary>
/// Message envelope sent to Service Bus. Routing fields are plaintext so
/// the broker can inspect and filter on them. Sensitive fields are
/// redacted into <see cref="EncryptedPayload"/> by EncryptionService.Redact.
/// </summary>
public sealed class MessageEnvelope
{
	public string EventType    { get; set; } = "";
	public int    OrderCount   { get; set; }
	public string Timestamp    { get; set; } = "";
	public string ServiceToken { get; set; } = "";

	// ── Exercise 11, TODO 1B ─────────────────────────────────────────────────
	// GOAL: Mark QueriedBy and OboToken as sensitive so Redact<T>() encrypts
	// them. These fields contain PII (username) and a security token —
	// neither should be visible to the broker or any queue observer.
	//
	// HINT 1 — Add the [Sensitive] attribute you defined in TODO 1A above
	//           to each of the two property declarations below.
	// HINT 2 — See solutions/exercise-11/SecurityHelper for the full implementation.
	//
	// YOUR CODE STARTS HERE ↓
	public string? QueriedBy { get; set; }
	public string? OboToken  { get; set; }
	// YOUR CODE ENDS HERE ↑
	// ─────────────────────────────────────────────────────────────────────────

	/// <summary>Encrypted JSON containing the [Sensitive] properties. Filled by Redact, consumed by Restore.</summary>
	public string? EncryptedPayload { get; set; }
}
