using System.Collections.Concurrent;

namespace ReportsService.Data;

public class ReportStore
{
    private readonly ConcurrentBag<ReportEntry> _entries = new();

    public void Add(ReportEntry entry) => _entries.Add(entry);

    public IReadOnlyList<ReportEntry> All => _entries.ToList();
}
