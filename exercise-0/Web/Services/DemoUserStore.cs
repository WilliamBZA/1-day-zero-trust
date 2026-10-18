namespace Web.Services;

// ── PIP ────────────────────────────────────────────────────────────────────
// Policy Information Point: this store is the authoritative source of user
// attributes — specifically username and roles. AccountController reads from
// here during login and converts the result into ClaimsPrincipal claims.
// Those claims are the runtime data the PDP (AdminHandler) reads when it
// evaluates whether a request is authorised.
// ───────────────────────────────────────────────────────────────────────────
public sealed class DemoUserStore
{
    private static readonly IReadOnlyList<DemoUser> Users =
    [
        new("alice", "Pass123$", ["Admin"]),
        new("bob",   "Pass123$", []),
    ];

    public DemoUser? ValidateCredentials(string Username, string Password) =>
        Users.FirstOrDefault(User =>
            string.Equals(User.Username, Username, StringComparison.OrdinalIgnoreCase)
            && User.Password == Password);
}

public sealed record DemoUser(string Username, string Password, IReadOnlyList<string> Roles);
