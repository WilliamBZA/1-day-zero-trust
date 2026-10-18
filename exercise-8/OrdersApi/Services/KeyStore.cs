using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace OrdersApi.Services;

public sealed class KeyStore
{
    // ── Exercise 8, TODO 2 ────────────────────────────────────────────────────
    // GOAL: Read all signing keys from config and expose them as a list so
    // OrdersApi can validate tokens signed by any currently trusted key —
    // enabling zero-downtime rotation.
    //
    // HINT 1 — Read the key entries from config.GetSection("Jwt:Keys").GetChildren().
    //           For each entry, create a SymmetricSecurityKey from e["Value"] bytes
    //           and set its KeyId property to e["Id"].
    // HINT 2 — ActiveKeyId is the Id of the entry whose IsActive is true. JSON
    //           true reaches IConfiguration as the string "True", so compare with
    //           string.Equals(e["IsActive"], "true", StringComparison.OrdinalIgnoreCase).
    //           Assign the full list to AllKeys.
    // HINT 3 — See solutions/exercise-8/ for the full implementation.
    //
    // YOUR CODE STARTS HERE ↓
    public KeyStore(IConfiguration config) { }

    public IReadOnlyList<SecurityKey> AllKeys { get; } = [];

    public string ActiveKeyId { get; } = "";
    // YOUR CODE ENDS HERE ↑
    // ─────────────────────────────────────────────────────────────────────────
}
