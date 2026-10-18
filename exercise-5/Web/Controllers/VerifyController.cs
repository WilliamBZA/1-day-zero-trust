using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Tells the attendee whether each TODO of this exercise behaves correctly. It only
/// summarises what the Audit log and the Orders page already observed; there is nothing to operate here.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class VerifyController(AuditLogService AuditLog, OrdersOutcomeLog Outcomes) : Controller
{
	private const string Done    = "done";
	private const string NotDone = "notDone";
	private const string Unknown = "unknown";

	/// <summary>The audience the Reports Service expects (<c>OboToken:Audience</c>).</summary>
	private const string ReportsAudience = "ReportService";

	/// <summary>How long a published message may take to show up before its absence counts as an answer.</summary>
	private static readonly TimeSpan RefreshInterval = TimeSpan.FromSeconds(5);

	private static readonly TodoHeading[] Headings =
	[
		new("1", "Build the OBO token"),
		new("2", "Publish the audit message"),
		new("3", "Validate the OBO token on receipt")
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
				Exercise = 5,
				Todos    = new[]
				{
					OboTokenBuilt(Snapshot, Link),
					MessagePublished(Snapshot, Link),
					TokenValidated(Snapshot, Link)
				},
				At       = DateTimeOffset.UtcNow
			});
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return StatusCode(StatusCodes.Status502BadGateway, new { Error = $"The Orders API did not answer ({Error.Message})." });
		}
	}

	// TODO 1 — the token is minted for the Reports Service, on behalf of the user.
	private TodoStatus OboTokenBuilt(AuditLogSnapshot Snapshot, string Link)
	{
		var Title  = Headings[0].Title;
		var Latest = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "orders");

		if (Outcomes.Latest is { ExceptionType: "NotImplementedException" })
			return new("1", Title, NotDone,
				"The last Orders view failed: CreateOboToken threw NotImplementedException. Implement OboTokenService.CreateOboToken, restart the Orders API and open Orders again.",
				Link);

		if (Latest is null)
			return new("1", Title, Unknown, "No orders event has been published yet. Open Orders as alice (TODO 2 publishes it), then check back.", Link);

		// What the Reports Service said, when it rejected this very token.
		var Rejected = Latest is { State: "rejected", Reason: "InvalidOboToken" };
		var Said     = Latest.Description ?? "InvalidOboToken";
		var Then     = Rejected ? $" The Reports Service rejected it: {Said}." : "";

		if (!Latest.Token.Present)
			return Rejected
				? new("1", Title, NotDone, $"The Reports Service rejected the newest token: {Said}. Check the signing key, issuer and audience in CreateOboToken.", Link)
				: new("1", Title, NotDone, "The newest published message carries no readable user token.", Link);

		if (Latest.Token.Audience != ReportsAudience)
			return new("1", Title, NotDone,
				$"The newest token's audience is {Latest.Token.Audience ?? "empty"}; the Reports Service expects {ReportsAudience} (OboToken:Audience).{Then}",
				Link);

		if (Latest.Token.Actor != "orders-api")
			return new("1", Title, NotDone,
				$"The newest token's act claim is {Latest.Token.Actor ?? "missing"}; it should name the acting service, orders-api.{Then}",
				Link);

		if (Rejected)
			return new("1", Title, NotDone,
				$"The Reports Service rejected the newest token: {Said}. Check the signing key and issuer in CreateOboToken.",
				Link);

		return new("1", Title, Done, $"The newest token is for audience {ReportsAudience} and names orders-api as the actor.", Link);
	}

	// TODO 2 — viewing the orders puts one message on the bus.
	private TodoStatus MessagePublished(AuditLogSnapshot Snapshot, string Link)
	{
		var Title = Headings[1].Title;
		var Last  = Outcomes.Latest;

		if (Last is null)
			return new("2", Title, Unknown, "Orders has not been viewed in this run. Open Orders as alice, then check back.", Link);

		if (Snapshot.Rows.Any(Row => Row.Kind == "orders" && Row.PublishedAt >= Last.StartedAt.AddSeconds(-1)))
			return new("2", Title, Done, "The last Orders view published a message.", Link);

		if (Last.Status is null or >= 400)
			return new("2", Title, Unknown,
				$"The last Orders view failed{(Last.Status is { } Status ? $" ({Status})" : "")}, so nothing was published. Fix that first.",
				Link);

		if (DateTimeOffset.UtcNow - Last.At < RefreshInterval)
			return new("2", Title, Unknown, "Orders was just viewed; checking whether a message followed.", Link);

		return new("2", Title, NotDone,
			$"Orders was viewed at {Last.StartedAt.UtcDateTime:HH:mm:ss} UTC and no message followed. Publish the audit message in GetAllOrders, restart the Orders API and open Orders again.",
			Link);
	}

	// TODO 3 — a good token is recorded, a forged one is dead-lettered.
	private static TodoStatus TokenValidated(AuditLogSnapshot Snapshot, string Link)
	{
		var Title  = Headings[2].Title;
		var Latest = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "orders");
		var Forged = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "test:forgedUserToken");

		if (Latest is { State: "rejected", Reason: "MaxDeliveryCountExceeded" } && Latest.Note?.Contains("NotImplementedException") == true)
			return new("3", Title, NotDone,
				"The newest event ended Processing failed repeatedly: ProcessMessageAsync still throws NotImplementedException. Implement it, restart the Reports Service and view orders again.",
				Link);

		if (Forged is { State: "verified" })
			return new("3", Title, NotDone,
				"The forged-user-token test event was accepted: the Worker does not reject a token signed with a key it does not share.",
				Link);

		if (Forged is { State: "rejected" } && Forged.Reason != "InvalidOboToken")
			return new("3", Title, NotDone,
				$"The forged-user-token test event was dead-lettered with {Forged.Reason ?? "no reason"} instead of InvalidOboToken.",
				Link);

		// A normal event whose token failed validation proves the check runs; TODO 1 owns the token.
		if (Latest is { State: "rejected", Reason: "InvalidOboToken" })
			return new("3", Title, Done,
				$"The Worker rejected the newest event's token ({Latest.Description ?? "InvalidOboToken"}), so validation runs. The token itself is TODO 1's concern.",
				Link);

		var Accepted = Latest is { State: "verified" };
		var Rejected = Forged is { State: "rejected", Reason: "InvalidOboToken" };

		if (Accepted && Rejected)
			return new("3", Title, Done, "A real message is recorded and the forged user token is dead-lettered with InvalidOboToken.", Link);

		List<string> Missing = [];

		if (!Accepted)
			Missing.Add("a verified orders event (finish TODOs 1 and 2, then open Orders)");

		if (!Rejected)
			Missing.Add("the forged-user-token test event rejected (send it from the Audit log)");

		return new("3", Title, Unknown, $"Still to observe: {string.Join("; ", Missing)}.", Link);
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(string Key, string Title, string State, string Detail, string Link);

/// <summary>A TODO as the Verify page lists it.</summary>
public sealed record class TodoHeading(string Key, string Title);
