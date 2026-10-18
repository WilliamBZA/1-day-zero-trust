namespace SecurityHelper;

// ── Exercise 11, TODO 1A ──────────────────────────────────────────────────────
// GOAL: Define a marker attribute that tags message properties containing
// sensitive data. Redact<T>() uses reflection to find decorated properties,
// encrypts them into EncryptedPayload, and nulls them in the envelope so the
// broker only sees routing fields (EventType, OrderCount, Timestamp).
//
// HINT 1 — Declare public sealed class SensitiveAttribute : Attribute. The name
//           is fixed: EncryptionService already refers to it, which is why the
//           solution does not compile until this TODO is done.
//           Apply [AttributeUsage(AttributeTargets.Property)] to restrict it
//           to property declarations only.
// HINT 2 — See solutions/exercise-11/SecurityHelper for the full implementation.
//
// YOUR CODE STARTS HERE ↓

// YOUR CODE ENDS HERE ↑
// ─────────────────────────────────────────────────────────────────────────────
