namespace OrdersApi.Models;

// ── Exercise 9, TODO 1 ───────────────────────────────────────────────────────
// GOAL: Add a ServiceToken field so the signed service identity proof travels
// with the message payload. ReportsService will validate this token to confirm
// the message came from OrdersApi before processing the OBO token.
//
// HINT 1 — Add `string ServiceToken` as a positional parameter of the record,
//           after OboToken.
// HINT 2 — The field must be named exactly ServiceToken — the receiver
//           deserialises this by name (case-insensitive).
// HINT 3 — See solutions/exercise-9/ for the full implementation.
// ─────────────────────────────────────────────────────────────────────────────

public record ReportsMessage(
	string EventType,
	string QueriedBy,
	int    OrderCount,
	string Timestamp,
	string OboToken);
