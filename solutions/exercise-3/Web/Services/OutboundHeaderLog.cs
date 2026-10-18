namespace Web.Services;

/// <summary>
/// What the Orders page's outbound calls looked like: which path was requested and whether an
/// <c>Authorization: Bearer</c> header went with it. Written by <see cref="OutboundHeaderHandler"/>;
/// read by the Orders page ("no Authorization header was sent") and the progress rules.
/// </summary>
public sealed class OutboundHeaderLog
{
	private const int Capacity = 20;

	private readonly Lock _gate = new();
	private readonly List<OutboundCall> _calls = [];

	/// <summary>Newest first.</summary>
	public IReadOnlyList<OutboundCall> All
	{
		get
		{
			lock (_gate)
			{
				return [.. _calls];
			}
		}
	}

	public OutboundCall? Latest
	{
		get
		{
			lock (_gate)
			{
				return _calls.Count > 0 ? _calls[0] : null;
			}
		}
	}

	public void Record(string Path, bool HasBearer)
	{
		lock (_gate)
		{
			_calls.Insert(0, new OutboundCall(DateTimeOffset.UtcNow, Path, HasBearer));

			if (_calls.Count > Capacity)
				_calls.RemoveRange(Capacity, _calls.Count - Capacity);
		}
	}
}

/// <summary>One call to the Orders API: when, which path, and whether a bearer header went with it.</summary>
public sealed record class OutboundCall(DateTimeOffset At, string Path, bool HasBearer);

/// <summary>
/// Sits on the <see cref="OrdersApiClient"/> pipeline and notes, for every request, whether it carries
/// a bearer token. Probes (see <see cref="ProbeKey"/>) are left out so they never look like an Orders view.
/// </summary>
public sealed class OutboundHeaderHandler(OutboundHeaderLog Log) : DelegatingHandler
{
	/// <summary>Set on a request that is a progress probe and not a page view.</summary>
	public static readonly HttpRequestOptionsKey<bool> ProbeKey = new("Web.Probe");

	protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage Request, CancellationToken Cancel)
	{
		if (!Request.Options.TryGetValue(ProbeKey, out var IsProbe) || !IsProbe)
		{
			Log.Record(Request.RequestUri?.AbsolutePath ?? "?", Request.Headers.Authorization is { Scheme: "Bearer" });
		}

		return base.SendAsync(Request, Cancel);
	}
}
