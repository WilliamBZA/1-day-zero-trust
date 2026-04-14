using OrdersApi.Models;

namespace OrdersApi.Data;

public static class OrderStore
{
    public static readonly IReadOnlyList<Order> All =
    [
        new(1, "Laptop Pro 16\"",   "alice", 2499.99m),
        new(2, "Wireless Keyboard", "alice",   89.99m),
        new(3, "USB-C Hub",         "bob",     49.99m),
        new(4, "Monitor 4K 27\"",   "bob",    699.99m),
        new(5, "Standing Desk",     "alice", 1199.99m),
        new(6, "Ergonomic Chair",   "bob",   799.99m),
    ];
}
