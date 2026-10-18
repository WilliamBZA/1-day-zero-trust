using System.Text.RegularExpressions;

namespace Web.Services;

/// <summary>
/// What the Orders page's last calls to the Orders API got back, newest first. The
/// progress rules read it ("the last Orders view failed with NotImplementedException").
/// </summary>
public sealed class OrdersOutcomeLog
{
	private const int Capacity = 50;

	private readonly Lock _gate = new();
	private readonly List<OrdersOutcome> _outcomes = [];

	/// <summary>Newest first.</summary>
	public IReadOnlyList<OrdersOutcome> All
	{
		get
		{
			lock (_gate)
			{
				return [.. _outcomes];
			}
		}
	}

	public OrdersOutcome? Latest
	{
		get
		{
			lock (_gate)
			{
				return _outcomes.Count > 0 ? _outcomes[0] : null;
			}
		}
	}

	public void Record(string User, DateTimeOffset StartedAt, int? Status, string? ExceptionType)
	{
		lock (_gate)
		{
			_outcomes.Insert(0, new OrdersOutcome(StartedAt, DateTimeOffset.UtcNow, User, Status, ExceptionType));

			if (_outcomes.Count > Capacity)
				_outcomes.RemoveRange(Capacity, _outcomes.Count - Capacity);
		}
	}
}

/// <summary>
/// One Orders call: when it started, when it ended, who made it and what came back.
/// <c>Status</c> is null when the Orders API did not answer.
/// </summary>
public sealed record class OrdersOutcome(DateTimeOffset StartedAt, DateTimeOffset At, string User, int? Status, string? ExceptionType);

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
