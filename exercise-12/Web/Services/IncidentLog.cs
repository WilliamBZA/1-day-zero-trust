namespace Web.Services;

/// <summary>
/// What this Web app saw of the incident since it started, newest first: lock-out attempts,
/// certificate checks, Orders calls and token checks. The Incident response page, the Token
/// ledger and the progress rules read it; nothing is kept beyond this process.
/// </summary>
public sealed class IncidentLog
{
	private const int Capacity = 50;

	private readonly Lock _gate = new();
	private readonly List<LockOutAttempt> _lockOuts = [];
	private readonly List<CertificateCheck> _certificateChecks = [];
	private readonly List<OrdersOutcome> _orders = [];
	private readonly Dictionary<string, TokenCheck> _tokenChecks = [];

	/// <summary>Newest first.</summary>
	public IReadOnlyList<LockOutAttempt> LockOuts
	{
		get
		{
			lock (_gate)
			{
				return [.. _lockOuts];
			}
		}
	}

	/// <summary>Newest first.</summary>
	public IReadOnlyList<CertificateCheck> CertificateChecks
	{
		get
		{
			lock (_gate)
			{
				return [.. _certificateChecks];
			}
		}
	}

	/// <summary>Newest first.</summary>
	public IReadOnlyList<OrdersOutcome> Orders
	{
		get
		{
			lock (_gate)
			{
				return [.. _orders];
			}
		}
	}

	public void RecordLockOut(string Admin, string Username, int? Status, string? Jti, string? ExceptionType)
	{
		lock (_gate)
		{
			Add(_lockOuts, new LockOutAttempt(DateTimeOffset.UtcNow, Admin, Username, Status, Jti, ExceptionType));
		}
	}

	public void RecordCertificateCheck(string Kind, int? Status, bool PinReported, string? Thumbprint)
	{
		lock (_gate)
		{
			Add(_certificateChecks, new CertificateCheck(DateTimeOffset.UtcNow, Kind, Status, PinReported, Thumbprint));
		}
	}

	public void RecordOrders(string User, DateTimeOffset StartedAt, int? Status, string? ExceptionType)
	{
		lock (_gate)
		{
			Add(_orders, new OrdersOutcome(StartedAt, DateTimeOffset.UtcNow, User, Status, ExceptionType));
		}
	}

	public void RecordTokenCheck(string Jti, int? Status)
	{
		lock (_gate)
		{
			_tokenChecks[Jti] = new TokenCheck(DateTimeOffset.UtcNow, Status);
		}
	}

	public TokenCheck? TokenCheckFor(string Jti)
	{
		lock (_gate)
		{
			return _tokenChecks.GetValueOrDefault(Jti);
		}
	}

	private static void Add<T>(List<T> Entries, T Entry)
	{
		Entries.Insert(0, Entry);

		if (Entries.Count > Capacity)
			Entries.RemoveRange(Capacity, Entries.Count - Capacity);
	}
}

/// <summary>
/// One lock-out: who asked, whose token the Orders API was asked to revoke, what it answered
/// and, on a 200, the jti it revoked. <c>Status</c> is null when the Orders API did not answer.
/// </summary>
public sealed record class LockOutAttempt(DateTimeOffset At, string Admin, string Username, int? Status, string? Jti, string? ExceptionType);

/// <summary>
/// One certificate check: <c>Kind</c> is <see cref="Impostor"/> or <see cref="Retired"/>,
/// <c>PinReported</c> whether the Orders API said a thumbprint was pinned when it ran.
/// </summary>
public sealed record class CertificateCheck(DateTimeOffset At, string Kind, int? Status, bool PinReported, string? Thumbprint)
{
	public const string Impostor = "impostor";
	public const string Retired = "retired";
}

/// <summary>One Orders call: when it started, when it ended, who made it and what came back.</summary>
public sealed record class OrdersOutcome(DateTimeOffset StartedAt, DateTimeOffset At, string User, int? Status, string? ExceptionType);

/// <summary>The Orders API's verdict on one ledger token the last time Check was pressed.</summary>
public sealed record class TokenCheck(DateTimeOffset At, int? Status);
