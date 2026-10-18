namespace ReportsService.Data;

public record ReportEntry(
    string               QueriedBy,
    int                  OrderCount,
    string               Timestamp,
    IReadOnlyList<string> Claims)
{
    // Delivery details: the Worker's pre-built wrapper fills these in after the message
    // handler has recorded the entry, so the handler keeps constructing it with four arguments.
    public string?         MessageId      { get; init; }
    public string?         Subject        { get; init; }
    public DateTimeOffset? EnqueuedTime   { get; init; }
    public DateTimeOffset? ProcessedAt    { get; init; }
    public DateTime?       TokenValidFrom { get; init; }
    public DateTime?       TokenValidTo   { get; init; }
    public int?            DeliveryCount  { get; init; }
}
