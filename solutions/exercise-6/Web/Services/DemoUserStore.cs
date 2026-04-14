using System.Text;

namespace Web.Services;

public sealed class DemoUserStore
{
    private static readonly IReadOnlyList<DemoUser> Users =
    [
        new("alice", "Pass123$", ["Admin"]),
        new("bob", "Pass123$", ["Admin"])
    ];

    public DemoUser? ValidateCredentials(string Username, string Password)
    {
        return Users.FirstOrDefault(User =>
            string.Equals(User.Username, Username, StringComparison.OrdinalIgnoreCase)
            && User.Password == Password);
    }

    public DemoUser? GetByHandle(byte[] userHandle)
    {
        string username = Encoding.UTF8.GetString(userHandle);
        return Users.FirstOrDefault(u =>
            string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));
    }
}

public sealed record DemoUser(string Username, string Password, IReadOnlyList<string> Roles);
