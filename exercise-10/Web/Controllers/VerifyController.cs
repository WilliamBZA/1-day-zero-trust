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

	/// <summary>The key id both services are configured with.</summary>
	private const string ConfiguredKeyId = "enc-key-v1";

	/// <summary>Reasons the Worker's own checks give after the body was decrypted and parsed.</summary>
	private static readonly HashSet<string> AfterDecryption =
	[
		"InvalidBody", "InvalidServiceToken", "MessageIdMismatch", "ServiceTokenEnqueueTimeMismatch",
		"InvalidOboToken", "EnqueueTimeMismatch", "TokenExpiredAtEnqueueTime", "TokenNotYetValidAtEnqueueTime"
	];

	private static readonly TodoHeading[] Headings =
	[
		new("1", "Encrypt the message before publishing"),
		new("2", "Decrypt the message on receipt")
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
			var Latest   = Snapshot.Rows.FirstOrDefault(Row => Row.Kind == "orders");
			var Encrypt  = Encrypted(Latest, Link);

			return Json(new
			{
				Exercise = 10,
				Todos    = new[] { Encrypt, Decrypted(Snapshot, Latest, Encrypt, Link) },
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

	// TODO 1 — what reaches the broker is ciphertext with a key id, not JSON and not nothing.
	private TodoStatus Encrypted(AuditRow? Latest, string Link)
	{
		var Title = Headings[0].Title;

		if (Latest is null)
			return new("1", Title, Unknown, NoOrdersYet(), Link);

		var View = Latest.Broker;

		if (View.Kind == "empty")
			return new("1", Title, NotDone,
				"The published body is empty and x-key-id is blank. Call encryptionService.Encrypt(json) and publish the ciphertext with its key id.",
				Link);

		if (View.Kind is "json" or "envelope")
			return new("1", Title, NotDone,
				"The published body is readable JSON: anyone with access to the queue can read it. Publish the ciphertext, not the JSON.",
				Link);

		if (string.IsNullOrEmpty(View.KeyId))
			return new("1", Title, NotDone,
				"The body is ciphertext but the x-key-id property is blank, so the receiver cannot pick a key. Set it to the key id Encrypt returned.",
				Link);

		return new("1", Title, Done, $"The newest message body is ciphertext ({View.Bytes} bytes) with x-key-id {View.KeyId}.", Link);
	}

	// TODO 2 — the Reports Service turns that ciphertext back into the message.
	private static TodoStatus Decrypted(AuditLogSnapshot Snapshot, AuditRow? Latest, TodoStatus Encrypt, string Link)
	{
		var Title = Headings[1].Title;

		if (Latest is null)
			return new("2", Title, Unknown, "No orders event has been published yet.", Link);

		if (Encrypt.State != Done)
			return new("2", Title, Unknown,
				"Finish TODO 1 first: an empty or readable body proves nothing about decryption.",
				Link);

		if (Latest.State is "pending" or "unreachable" or "unknown")
			return new("2", Title, Unknown,
				$"The newest message has no verdict yet ({Latest.StatusText}).{Latest.Note?.Insert(0, " ")}",
				Link);

		if (Latest.State == "verified")
			return new("2", Title, Done, "The Reports Service decrypted the newest message and recorded it.", Link);

		if (Latest.Reason == "MaxDeliveryCountExceeded" && Latest.Note?.Contains("JsonException") == true)
			return new("2", Title, NotDone,
				"The Reports Service never decrypted the body: it tried to read ciphertext as JSON (JsonException) until the broker gave up. Call _encryptionService.Decrypt(...) in the TODO block.",
				Link);

		var Held = Snapshot.Entries.Select(Entry => Entry.KeyId).Append(ConfiguredKeyId).Contains(Latest.Broker.KeyId);

		if (Latest.Reason == "DecryptionFailed" && Held)
			return new("2", Title, NotDone,
				$"Decryption failed although the Reports Service holds key {Latest.Broker.KeyId}: {Latest.Description ?? "check the arguments"}. Pass the body first and the key id second.",
				Link);

		if (Latest.Reason is not null && AfterDecryption.Contains(Latest.Reason))
			return new("2", Title, Done,
				$"The message got past decryption and was rejected later with {Latest.Reason}: that check runs after TODO 2's block.",
				Link);

		return new("2", Title, NotDone,
			$"The newest message was dead-lettered with {Latest.Reason ?? "no reason"}.{Latest.Note?.Insert(0, " ")}",
			Link);
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(string Key, string Title, string State, string Detail, string Link);

/// <summary>A TODO as the Verify page lists it.</summary>
public sealed record class TodoHeading(string Key, string Title);
