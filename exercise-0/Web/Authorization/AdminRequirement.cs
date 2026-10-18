namespace Web.Authorization;

// ── PDP ────────────────────────────────────────────────────────────────────
// This requirement type is the contract between the PAP (policy definition
// in Program.cs) and the PDP (AdminHandler). A policy that includes this
// requirement tells the framework: "ask AdminHandler whether this principal
// satisfies the AdminOnly rule."
// ───────────────────────────────────────────────────────────────────────────
public sealed class AdminRequirement : IAuthorizationRequirement { }
