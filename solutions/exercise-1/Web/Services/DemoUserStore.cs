namespace Web.Services;

public sealed class DemoUserStore
{
    private static readonly IReadOnlyList<DemoUser> Users =
    [
        new("alice", "Pass123$", ["Admin"]),
        new("bob", "Pass123$", ["User"])
    ];

    public DemoUser? ValidateCredentials(string Username, string Password)
    {
        return Users.FirstOrDefault(User =>
            string.Equals(User.Username, Username, StringComparison.OrdinalIgnoreCase)
            && User.Password == Password);
    }
}

public sealed record DemoUser(string Username, string Password, IReadOnlyList<string> Roles);
