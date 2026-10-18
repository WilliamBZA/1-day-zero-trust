using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Tells the attendee whether each TODO of this exercise behaves correctly. It only
/// summarises what the Audit log already observed; there is nothing to operate here.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class VerifyController(AuditLogService AuditLog, OrdersOutcomeLog Outcomes) : Controller
{
	private const string Done    = "done";
	private const string NotDone = "notDone";
	private const string Unknown = "unknown";

	private static readonly TodoHeading[] Headings =
	[
		new("1",  "Add ServiceToken to the message model"),
		new("2",  "Generate and attach the service token"),
		new("3A", "Keep the service token parameters"),
		new("3B", "Validate the service token on receipt")
	];

	public IActionResult Index() => View(Headings);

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
				Exercise = 9,
				Todos    = new[]
				{
					ServiceTokenPresent(Snapshot, Link),
					TokenBoundToMessage(Snapshot, Link),
					ForgedSenderRejected(Snapshot, Link),
					AllPathsRejected(Snapshot, Link)
				},
				At       = DateTimeOffset.UtcNow
			});
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return StatusCode(StatusCodes.Status502BadGateway, new { Error = $"The Orders API did not answer ({Error.Message})." });
		}
	}

	// TODO 1 and 2 read the newest orders event the Orders API published.
	private AuditRow? LatestOrders(AuditLogSnapshot Snapshot) =>
		Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "orders");

	private string NoOrdersYet()
	{
		var Last = Outcomes.Latest;

		var Why = Last is { Status: null }
			? " The last Orders view could not reach the Orders API."
			: Last is { Status: >= 400 } Failed
				? $" The last Orders view failed ({Failed.Status}{(Failed.ExceptionType is null ? "" : " · " + Failed.ExceptionType)})."
				: "";

		return "No orders event has been published yet. Open Orders as alice, then check back." + Why;
	}

	// TODO 1 — the model has a ServiceToken field and the handler fills it.
	private TodoStatus ServiceTokenPresent(AuditLogSnapshot Snapshot, string Link)
	{
		var Title  = Headings[0].Title;
		var Latest = LatestOrders(Snapshot);

		if (Latest is null)
			return new("1", Title, Unknown, NoOrdersYet(), Link);

		if (Latest.Sender.Signed)
			return new("1", Title, Done, "The last published message carries a service token.", Link);

		return new("1", Title, NotDone,
			"The last published message carries no service token. Add ServiceToken to ReportsMessage (TODO 1), pass it from GetAllOrders (TODO 2), restart the Orders API and open Orders again.",
			Link);
	}

	// TODO 2 — the token is minted for this message: its jti is the id the broker was given.
	private TodoStatus TokenBoundToMessage(AuditLogSnapshot Snapshot, string Link)
	{
		var Title  = Headings[1].Title;
		var Latest = LatestOrders(Snapshot);

		if (Latest is null)
			return new("2", Title, Unknown, NoOrdersYet(), Link);

		if (!Latest.Sender.Signed)
			return new("2", Title, NotDone,
				"The last published message carries no service token. Mint one with serviceTokenService.CreateServiceToken(messageId) and pass it as ServiceToken.",
				Link);

		if (!Latest.Sender.Bound)
			return new("2", Title, NotDone,
				$"The service token's jti is {Latest.Sender.Jti ?? "empty"} but the broker was given {Latest.MessageId ?? "no message id"}. Add MessageId = messageId to the ServiceBusMessage initializer.",
				Link);

		if (Latest.Sender.SignedAt is null)
			return new("2", Title, NotDone, "The service token carries no enqueue_time claim.", Link);

		return new("2", Title, Done,
			$"The service token's jti is the message id the broker was given, signed at {Latest.Sender.SignedAt.Value.UtcDateTime:HH:mm:ss} UTC.",
			Link);
	}

	// TODO 3A — has no behaviour of its own; a forged sender is only rejected when the kept parameters are used.
	private static TodoStatus ForgedSenderRejected(AuditLogSnapshot Snapshot, string Link)
	{
		var Title  = Headings[2].Title;
		var Forged = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "test:forgedSender");

		if (Forged is null || Forged.State is "pending" or "unreachable" or "unknown")
			return new("3A", Title, Unknown,
				"This TODO has no behaviour of its own: it is proven by the signature check in TODO 3B. Send the forged-sender test event from the Audit log.",
				Link);

		if (Forged.State == "rejected" && Forged.Reason == "InvalidServiceToken")
			return new("3A", Title, Done,
				"The forged sender was dead-lettered with InvalidServiceToken, so the Worker validates with the parameters it kept.",
				Link);

		if (Forged.State is "verified" or "late")
			return new("3A", Title, NotDone,
				"The forged sender was accepted: nothing validates the service token against _serviceTokenParams yet (TODO 3B), or the field was never assigned (TODO 3A).",
				Link);

		return new("3A", Title, NotDone,
			$"The forged sender was dead-lettered with {Forged.Reason ?? "no reason"} instead of InvalidServiceToken.{Forged.Note?.Insert(0, " ")}",
			Link);
	}

	// TODO 3B — all three rejection paths of the service token behave.
	private static TodoStatus AllPathsRejected(AuditLogSnapshot Snapshot, string Link)
	{
		var Title = Headings[3].Title;

		// Rows are newest first, so the first match is the latest attempt at each path. A
		// resend only tells anything when its body carried a service token to transplant.
		var Resend = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "resend" && Row.Sender.Signed);
		var Forged = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "test:forgedSender");
		var Stale  = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "test:staleSenderToken");

		var Paths = new (AuditRow? Row, string Name, string Expected, string WhenAccepted, string ToDo)[]
		{
			(Resend, "The resend of a signed event", "MessageIdMismatch",
				"was accepted: a token minted for another message got through. Compare the token's jti with args.Message.MessageId and dead-letter MessageIdMismatch when they differ.",
				"resend an event published after TODO 2"),
			(Forged, "The forged-sender test event", "InvalidServiceToken",
				"was accepted: a token signed with a key the Reports Service does not share got through. Validate it with _serviceTokenParams and dead-letter InvalidServiceToken when that fails.",
				"send the forged-sender test event"),
			(Stale, "The stale-sender-token test event", "ServiceTokenEnqueueTimeMismatch",
				"was accepted: a token signed ten minutes ago got through. Compare its enqueue_time with args.Message.EnqueuedTime and dead-letter ServiceTokenEnqueueTimeMismatch when they differ by more than 30 seconds.",
				"send the stale-sender-token test event")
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
				return new("3B", Title, NotDone, $"{Name} {WhenAccepted}", Link);

			var Extra = Row.Reason switch
			{
				"EnqueueTimeMismatch" => " The user-token replay check fired first, so the service token's message binding is missing or comes after it.",
				"MaxDeliveryCountExceeded" => $" The Reports Service threw while processing it.{Row.Note?.Insert(0, " ")}",
				_ => ""
			};

			return new("3B", Title, NotDone,
				$"{Name} was dead-lettered with {Row.Reason ?? "no reason"} instead of {Expected}.{Extra}", Link);
		}

		if (Verified == 3)
			return new("3B", Title, Done, "All three rejection paths verified: transplanted token, forged sender and stale sender token.", Link);

		return new("3B", Title, Unknown, $"{Verified} of 3 rejection paths verified. Still to do: {string.Join("; ", Missing)}.", Link);
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(string Key, string Title, string State, string Detail, string Link);

/// <summary>A TODO as the Verify page lists it.</summary>
public sealed record class TodoHeading(string Key, string Title);
