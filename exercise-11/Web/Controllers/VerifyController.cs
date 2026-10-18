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

	private static readonly TodoHeading[] Headings =
	[
		new("1A", "Define the [Sensitive] attribute"),
		new("1B", "Mark the sensitive fields"),
		new("2A", "Finish Redact"),
		new("2B", "Finish Restore"),
		new("3",  "Publish with Redact"),
		new("4",  "Consume with Restore")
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

			// Newest first: the first match is the latest orders event, and the latest one that is an envelope.
			var Latest   = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "orders");
			var Envelope = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "orders" && Row.Broker.Kind == "envelope");

			var Publish   = PublishedAsEnvelope(Latest, Link);
			var Sensitive = FieldsHidden(Latest, Publish, Link);

			return Json(new
			{
				Exercise = 11,
				Todos    = new[]
				{
					AttributeDefined(Sensitive, Link),
					Sensitive,
					RedactFinished(Latest, Envelope, Link),
					RestoreFinished(Envelope, Link),
					Publish,
					Consumed(Envelope, Link)
				},
				At       = DateTimeOffset.UtcNow
			});
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return StatusCode(StatusCodes.Status502BadGateway, new { Error = $"The Orders API did not answer ({Error.Message})." });
		}
	}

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

	// TODO 3 — the body is a JSON envelope with an EncryptedPayload, not full-body ciphertext.
	private TodoStatus PublishedAsEnvelope(AuditRow? Latest, string Link)
	{
		var Title = Headings[4].Title;

		if (Latest is null)
			return new("3", Title, Unknown, NoOrdersYet(), Link);

		return Latest.Broker.Kind switch
		{
			"envelope" => new("3", Title, Done,
				"The newest message body is a JSON envelope with an EncryptedPayload field: the broker can read the routing fields.", Link),
			"ciphertext" => new("3", Title, NotDone,
				"The newest message body is still full-body ciphertext. Publish the envelope Redact returns, with ContentType application/json.", Link),
			"empty" => new("3", Title, NotDone, "The newest message body is empty.", Link),
			_ => new("3", Title, NotDone,
				"The newest message body is plain JSON without an EncryptedPayload: nothing was redacted. Publish the envelope Redact returns.", Link)
		};
	}

	// TODO 1B — QueriedBy and OboToken are marked [Sensitive], so they leave the clear envelope.
	private static TodoStatus FieldsHidden(AuditRow? Latest, TodoStatus Publish, string Link)
	{
		var Title = Headings[1].Title;

		if (Latest is null || Publish.State != Done)
			return new("1B", Title, Unknown,
				"Finish TODO 3 first: until the body is an envelope, nothing shows which fields are marked.", Link);

		var Readable = Latest.Broker.Readable;
		var Leaks    = new[] { "QueriedBy", "OboToken" }
			.Where(Field => Readable.Contains(Field, StringComparer.OrdinalIgnoreCase))
			.ToArray();

		if (Leaks.Length > 0)
			return new("1B", Title, NotDone,
				$"{string.Join(" and ", Leaks)} {(Leaks.Length == 1 ? "is" : "are")} readable in the envelope. Add [Sensitive] to both properties of MessageEnvelope.",
				Link);

		var Hidden = Latest.Broker.Hidden;

		if (Hidden.Contains("QueriedBy", StringComparer.OrdinalIgnoreCase) && Hidden.Contains("OboToken", StringComparer.OrdinalIgnoreCase))
			return new("1B", Title, Done, "QueriedBy and OboToken are null in the envelope; they travel inside EncryptedPayload.", Link);

		return new("1B", Title, Unknown, "The envelope carries neither field in clear nor as hidden: check that MessageEnvelope still has both properties.", Link);
	}

	// TODO 1A — has no behaviour of its own: the project does not build without the attribute.
	private static TodoStatus AttributeDefined(TodoStatus Sensitive, string Link)
	{
		var Title = Headings[0].Title;

		return Sensitive.State == Done
			? new("1A", Title, Done, "The attribute exists and marks the fields; that is what TODO 1B just proved.", Link)
			: new("1A", Title, Unknown,
				"This TODO is compile-only: the solution does not build without the attribute, and it is proven together with TODO 1B.",
				Link);
	}

	// TODO 2A — Redact returns instead of throwing.
	private TodoStatus RedactFinished(AuditRow? Latest, AuditRow? Envelope, string Link)
	{
		var Title = Headings[2].Title;

		if (Outcomes.Latest is { ExceptionType: "NotImplementedException" })
			return new("2A", Title, NotDone,
				"The last Orders view failed: Redact threw NotImplementedException. Finish it in EncryptionService.Redact, restart the Orders API and open Orders again.",
				Link);

		if (Envelope is not null)
			return new("2A", Title, Done, "An envelope with an EncryptedPayload was published, so Redact returned.", Link);

		return new("2A", Title, Unknown,
			Latest is null ? NoOrdersYet() : "No envelope has been published yet: TODO 3 makes the Orders API call Redact.",
			Link);
	}

	// TODO 2B — Restore returns the original envelope; the newest envelope is recorded.
	private static TodoStatus RestoreFinished(AuditRow? Envelope, string Link)
	{
		var Title = Headings[3].Title;

		if (Envelope is null)
			return new("2B", Title, Unknown, "No envelope has been published yet, so Restore has not run.", Link);

		if (Envelope.State == "verified")
			return new("2B", Title, Done, "The Reports Service restored the newest envelope and recorded it.", Link);

		if (Envelope.Reason == "MaxDeliveryCountExceeded" && Envelope.Note?.Contains("NotImplementedException") == true)
			return new("2B", Title, NotDone,
				"The Reports Service threw NotImplementedException while restoring the envelope: finish EncryptionService.Restore.",
				Link);

		return new("2B", Title, Unknown, $"The newest envelope has no usable verdict yet ({Envelope.StatusText}).", Link);
	}

	// TODO 4 — the Worker restores the envelope instead of decrypting the whole body.
	private static TodoStatus Consumed(AuditRow? Envelope, string Link)
	{
		var Title = Headings[5].Title;

		if (Envelope is null)
			return new("4", Title, Unknown, "No envelope has been published yet, so nothing has been consumed.", Link);

		if (Envelope.State == "verified")
			return new("4", Title, Done, "The Worker restored the newest envelope and recorded it.", Link);

		if (Envelope.Reason == "MaxDeliveryCountExceeded" && Envelope.Note?.Contains("FormatException") == true)
			return new("4", Title, NotDone,
				"Full-body Decrypt ran on a JSON envelope (FormatException). Use Restore in the TODO 4 block.",
				Link);

		return new("4", Title, Unknown, $"The newest envelope has no usable verdict yet ({Envelope.StatusText}).", Link);
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(string Key, string Title, string State, string Detail, string Link);

/// <summary>A TODO as the Verify page lists it.</summary>
public sealed record class TodoHeading(string Key, string Title);
