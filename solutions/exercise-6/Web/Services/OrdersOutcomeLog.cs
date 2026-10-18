using System.Text.RegularExpressions;

namespace Web.Services;

/// <summary>
/// What the Orders page and the Token ledger got back from the Orders API in this run:
/// Orders views, Revoke answers and Check verdicts. The progress rules and the ledger read it.
/// </summary>
public sealed class OrdersOutcomeLog
{
	private const int Capacity = 50;

	private readonly Lock _gate = new();
	private readonly List<OrdersOutcome> _orders = [];
	private readonly List<RevokeOutcome> _revokes = [];
	private readonly List<CheckOutcome> _checks = [];

	/// <summary>Orders views, newest first.</summary>
	public IReadOnlyList<OrdersOutcome> All
	{
		get
		{
			lock (_gate)
			{
				return [.. _orders];
			}
		}
	}

	public OrdersOutcome? Latest
	{
		get
		{
			lock (_gate)
			{
				return _orders.Count > 0 ? _orders[0] : null;
			}
		}
	}

	/// <summary>Revoke answers, newest first.</summary>
	public IReadOnlyList<RevokeOutcome> Revokes
	{
		get
		{
			lock (_gate)
			{
				return [.. _revokes];
			}
		}
	}

	/// <summary>Check verdicts, newest first.</summary>
	public IReadOnlyList<CheckOutcome> Checks
	{
		get
		{
			lock (_gate)
			{
				return [.. _checks];
			}
		}
	}

	public void Record(string User, DateTimeOffset StartedAt, int? Status, string? ExceptionType) =>
		Insert(_orders, new OrdersOutcome(StartedAt, DateTimeOffset.UtcNow, User, Status, ExceptionType));

	public void RecordRevoke(string Jti, int? Status, string? ExceptionType) =>
		Insert(_revokes, new RevokeOutcome(Jti, DateTimeOffset.UtcNow, Status, ExceptionType));

	public void RecordCheck(string Jti, ProbeVerdict Orders, ProbeVerdict Me) =>
		Insert(_checks, new CheckOutcome(Jti, DateTimeOffset.UtcNow, Orders, Me));

	private void Insert<T>(List<T> List, T Entry)
	{
		lock (_gate)
		{
			List.Insert(0, Entry);

			if (List.Count > Capacity)
				List.RemoveRange(Capacity, List.Count - Capacity);
		}
	}
}

/// <summary>One Orders call. <c>Status</c> is null when the Orders API did not answer.</summary>
public sealed record class OrdersOutcome(DateTimeOffset StartedAt, DateTimeOffset At, string User, int? Status, string? ExceptionType);

/// <summary>The Orders API's answer to Revoke for one token. <c>Status</c> is null when it did not answer.</summary>
public sealed record class RevokeOutcome(string Jti, DateTimeOffset At, int? Status, string? ExceptionType);

/// <summary>What one endpoint said to a probe: a status (null when unreachable) and, for a 5xx, the exception type.</summary>
public sealed record class ProbeVerdict(int? Status, string? ExceptionType);

/// <summary>A Check of one token against both endpoints.</summary>
public sealed record class CheckOutcome(string Jti, DateTimeOffset At, ProbeVerdict Orders, ProbeVerdict Me);

/// <summary>
/// The Orders API's answer to <c>GET /orders</c>. A failure keeps the status and the body, so
/// the Orders page can name the exception the developer exception page reports.
/// </summary>
public sealed record class OrdersResult(int Status, Web.Models.Order[]? Orders, string? Body)
{
	public bool IsSuccess => Orders is not null;

	/// <summary>The exception type name found in a 5xx body, without its namespace.</summary>
	public string? ExceptionType => ExceptionTypeIn(Body);

	private static readonly Regex TypeName = new(@"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)*([A-Za-z_][A-Za-z0-9_]*Exception)\b", RegexOptions.Compiled);

	public static string? ExceptionTypeIn(string? Body)
	{
		if (string.IsNullOrEmpty(Body))
			return null;

		var Match = TypeName.Match(Body);

		return Match.Success ? Match.Groups[1].Value : null;
	}
}

/// <summary>What the Orders page says when the Orders API refused or failed the call, and where to look.</summary>
public sealed record class OrdersFailure(
	string Headline,
	string Explanation,
	string LinkController,
	string LinkAction,
	string LinkText,
	string? LinkFragment = null,
	string? PostAction = null,
	string? PostText = null);
