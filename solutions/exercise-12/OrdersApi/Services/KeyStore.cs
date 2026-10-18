using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace OrdersApi.Services;

public sealed class KeyStore
{
    public KeyStore(IConfiguration config)
    {
        var entries = config.GetSection("Jwt:Keys").GetChildren().ToList();
        AllKeys = entries
            .Select(e => (SecurityKey)new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(e["Value"]!)) { KeyId = e["Id"] })
            .ToList();
        ActiveKeyId = entries.First(e => string.Equals(e["IsActive"], "true", StringComparison.OrdinalIgnoreCase))["Id"]!;
    }

    public IReadOnlyList<SecurityKey> AllKeys { get; }

    public string ActiveKeyId { get; }
}
