namespace ReportsService.Data;

public class ReportStore
{
    private readonly Lock _gate = new();
    private readonly List<ReportEntry> _entries = [];

    public void Add(ReportEntry Entry)
    {
        lock (_gate)
        {
            _entries.Add(Entry);
        }
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count;
            }
        }
    }

    /// <summary>Oldest first.</summary>
    public IReadOnlyList<ReportEntry> All
    {
        get
        {
            lock (_gate)
            {
                return [.. _entries];
            }
        }
    }

    /// <summary>
    /// Rewrites the entries added after the store held <paramref name="Before"/> entries.
    /// Used by the Worker's pre-built wrapper to add delivery details to what the
    /// message handler recorded.
    /// </summary>
    public void Annotate(int Before, Func<ReportEntry, ReportEntry> Update)
    {
        lock (_gate)
        {
            for (var i = Before; i < _entries.Count; i++)
                _entries[i] = Update(_entries[i]);
        }
    }
}
