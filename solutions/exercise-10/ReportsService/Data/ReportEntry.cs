namespace ReportsService.Data;

public record ReportEntry(
    string                QueriedBy,
    int                   OrderCount,
    string                Timestamp,
    IReadOnlyList<string> Claims,
    string?               MessageId,
    string?               Subject,
    DateTimeOffset        EnqueuedTime,
    DateTimeOffset        ProcessedAt,
    DateTime?             TokenValidFrom,
    DateTime              TokenValidTo,
    int                   DeliveryCount,
    string?               KeyId);
