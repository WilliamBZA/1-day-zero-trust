using Web.Models;

namespace Web.Controllers;

// ── PEP ────────────────────────────────────────────────────────────────────
// Policy Enforcement Point: [Authorize(Policy = "AdminOnly")] marks this
// controller as a protected resource. Before Index() runs, the framework's
// authorization middleware calls the PDP (AdminHandler) to evaluate the
// policy. If the PDP returns failure, the PEP returns 403 Forbidden and this
// action never executes.
// ───────────────────────────────────────────────────────────────────────────
[Authorize(Policy = "AdminOnly")]
public sealed class OrdersController : Controller
{
    private static readonly IReadOnlyList<Order> Orders =
    [
        new(1, "Laptop Pro 16\"",   "alice", 2499.99m),
        new(2, "Wireless Keyboard", "alice",   89.99m),
        new(3, "USB-C Hub",         "bob",     49.99m),
        new(4, "Monitor 4K 27\"",   "bob",    699.99m),
        new(5, "Standing Desk",     "alice", 1199.99m),
        new(6, "Ergonomic Chair",   "bob",   799.99m),
    ];

    public IActionResult Index() => View(Orders);
}
