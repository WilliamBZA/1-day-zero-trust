using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Tells the attendee whether each TODO of this exercise behaves correctly. It only
/// summarises what the Audit log already observed; there is nothing to operate here.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class VerifyController(AuditLogService AuditLog) : Controller
{
	private const string Done    = "done";
	private const string NotDone = "notDone";
	private const string Unknown = "unknown";

	private static readonly string[] Titles =
	[
		"Add the enqueue_time claim to OBO tokens",
		"Turn off wall-clock lifetime validation",
		"Implement time-anchored validation"
	];

	public IActionResult Index() => View(Titles);

	/// <summary>Polled by the Verify page and by the chips on the Exercise page.</summary>
	[HttpGet]
	public async Task<IActionResult> Status(CancellationToken Cancel)
	{
		try
		{
			var Snapshot = await AuditLog.LoadAsync(User, Cancel);
			var Link     = Url.Action("Index", "AuditLog")!;

			return Json(new
			{
				Exercise = 7,
				Todos    = new[] { SignedSendTime(Snapshot, Link), LifetimeOff(Snapshot, Link), TimeAnchored(Snapshot, Link) },
				At       = DateTimeOffset.UtcNow
			});
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return StatusCode(StatusCodes.Status502BadGateway, new { Error = $"The Orders API did not answer ({Error.Message})." });
		}
	}

	// TODO 1 — the Orders API signs its send time into the OBO token.
	private static TodoStatus SignedSendTime(AuditLogSnapshot Snapshot, string Link)
	{
		var Title  = Titles[0];
		var Latest = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "orders");

		if (Latest is null)
			return new(1, Title, Unknown, "No orders event has been published yet. Open Orders as alice, then check back.", Link);

		if (Latest.SignedAt is { } Signed)
			return new(1, Title, Done, $"The last published token carries an enqueue_time claim ({Signed.UtcDateTime:HH:mm:ss} UTC).", Link);

		if (Latest.Reason == "MaxDeliveryCountExceeded")
			return new(1, Title, NotDone,
				"The last published token has no enqueue_time claim, and the Reports Service threw while reading it — TODO 3 expects the claim — so the broker gave up on the message. Add the claim in OboTokenService, restart the Orders API and open Orders again.",
				Link);

		return new(1, Title, NotDone,
			"The last published token has no enqueue_time claim. Add it to the claims in OboTokenService.CreateOboToken, restart the Orders API and open Orders again.",
			Link);
	}

	// TODO 2 — the Reports Service stops judging tokens against the wall clock.
	private static TodoStatus LifetimeOff(AuditLogSnapshot Snapshot, string Link)
	{
		var Title = Titles[1];

		if (!Snapshot.Pipeline.Reachable)
			return new(2, Title, Unknown, $"The Reports Service is not reachable at {Snapshot.Pipeline.Url}. Start it, then check back.", Link);

		if (!Snapshot.Pipeline.ValidateLifetime)
			return new(2, Title, Done, "The Reports Service reports that lifetime validation is off.", Link);

		return new(2, Title, NotDone,
			"The Reports Service still validates token lifetime against the wall clock. Set ValidateLifetime = false in ReportsService/Program.cs and restart it.",
			Link);
	}

	// TODO 3 — replays and out-of-time tokens are dead-lettered, judged against the broker's enqueue time.
	private static TodoStatus TimeAnchored(AuditLogSnapshot Snapshot, string Link)
	{
		var Title      = Titles[2];
		var LifetimeOn = Snapshot.Pipeline.Reachable && Snapshot.Pipeline.ValidateLifetime;

		// Rows are newest first, so the first match is the latest attempt at each path.
		// A resend only tells anything when it is older than the skew window, its token
		// is signed, and wall-clock validation is not rejecting it first.
		var Replay = LifetimeOn
			? null
			: Snapshot.Rows.FirstOrDefault(Row =>
				Row.Kind == "resend" && Row.SignedAt is not null && Row.ResendAfterSeconds > AuditLogService.SkewWindowSeconds);

		var Stale = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "test:staleToken");
		var Ahead = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "test:clockAhead");

		var Paths = new (AuditRow? Row, string Name, string Expected, string WhenAccepted, string ToDo)[]
		{
			(Replay, "The resend of an event older than 30 seconds", "EnqueueTimeMismatch",
				"was accepted, so the replay went undetected. Compare the enqueue_time claim with args.Message.EnqueuedTime and dead-letter EnqueueTimeMismatch when they differ by more than 30 seconds.",
				LifetimeOn
					? "finish TODO 2, then resend an event that is more than 30 seconds old"
					: "resend an event that is more than 30 seconds old"),
			(Stale, "The stale-token test event", "TokenExpiredAtEnqueueTime",
				"was accepted: an expired token got through because nothing checks it against the enqueue time. Dead-letter TokenExpiredAtEnqueueTime when the token's expiry is before the enqueue time minus the skew.",
				"send the stale-token test event"),
			(Ahead, "The clock-ahead test event", "TokenNotYetValidAtEnqueueTime",
				"was accepted: a token that was not valid yet got through because nothing checks it against the enqueue time. Dead-letter TokenNotYetValidAtEnqueueTime when the token's not-before is after the enqueue time plus the skew.",
				"send the clock-ahead test event")
		};

		var Verified = 0;
		List<string> Missing = [];

		foreach (var (Row, Name, Expected, WhenAccepted, ToDo) in Paths)
		{
			// No outcome yet: nothing to judge.
			if (Row is null || Row.State is "pending" or "unreachable" or "unknown")
			{
				Missing.Add(ToDo);
				continue;
			}

			if (Row.State == "rejected" && Row.Reason == Expected)
			{
				Verified++;
				continue;
			}

			if (Row.State is "verified" or "late")
				return new(3, Title, NotDone, $"{Name} {WhenAccepted}", Link);

			var Extra = Row.Reason switch
			{
				"InvalidOboToken"          => " Wall-clock validation rejected it before your check ran; finish TODO 2 first.",
				"MaxDeliveryCountExceeded" => " The Reports Service threw while processing it; check that TODO 1 signs the send time.",
				_                          => ""
			};

			return new(3, Title, NotDone,
				$"{Name} was dead-lettered with {Row.Reason ?? "no reason"} instead of {Expected}.{Extra}", Link);
		}

		if (Verified == 3)
			return new(3, Title, Done, "All three rejection paths verified: replay, stale token and clock ahead.", Link);

		return new(3, Title, Unknown, $"{Verified} of 3 rejection paths verified. Still to do: {string.Join("; ", Missing)}.", Link);
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(int Number, string Title, string State, string Detail, string Link);
