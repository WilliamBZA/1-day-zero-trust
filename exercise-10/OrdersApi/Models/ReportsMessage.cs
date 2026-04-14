namespace OrdersApi.Models;

public record ReportsMessage(
    string EventType,
    string QueriedBy,
    int    OrderCount,
    string Timestamp,
    string OboToken,
    string ServiceToken);
