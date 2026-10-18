namespace ReportsService.Data;

public record ReportEntry(
    string               QueriedBy,
    int                  OrderCount,
    string               Timestamp,
    IReadOnlyList<string> Claims,
    string?               KeyId       = null,
    DateTimeOffset?       ProcessedAt = null);
