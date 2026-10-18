using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// The exercise-5 lab: every orders-viewed event the Orders API published, the user token it
/// carried and what the Reports Service did with it. Admin only.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class AuditLogController(AuditLogService AuditLog) : Controller
{
	public IActionResult Index() => View();

	/// <summary>Polled by the page: pipeline state plus one row per published event.</summary>
	[HttpGet]
	public async Task<IActionResult> Events(CancellationToken Cancel)
	{
		try
		{
			var Snapshot = await AuditLog.LoadAsync(User, Cancel);

			return Json(new { Snapshot.Pipeline, Snapshot.Rows, At = DateTimeOffset.UtcNow });
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return BadGateway($"The Orders API did not answer ({Error.Message}).");
		}
	}

	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Resend(string Id, CancellationToken Cancel)
	{
		try
		{
			var Resent = await AuditLog.ResendAsync(User, Id, Cancel);

			return Json(new { Ok = true, Resent.MessageId });
		}
		catch (HttpRequestException Error) when (Error.StatusCode == HttpStatusCode.NotFound)
		{
			return NotFound(new { Error = "The Orders API no longer has that event. It restarted, or the event aged out of the newest fifty." });
		}
		catch (HttpRequestException Error) when (Error.StatusCode == HttpStatusCode.BadRequest)
		{
			return BadRequest(new { Error = "That event has no message id, so it cannot be resent." });
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return BadGateway($"The Orders API could not resend it ({Error.Message}).");
		}
	}

	/// <summary>Asks the Orders API whether it would accept the token a published message carries.</summary>
	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> TryToken(string Id, CancellationToken Cancel)
	{
		try
		{
			var Result = await AuditLog.TryTokenAsync(User, Id, Cancel);

			return Json(new { Ok = true, Result.Accepted, Result.Reason });
		}
		catch (HttpRequestException Error) when (Error.StatusCode == HttpStatusCode.NotFound)
		{
			return NotFound(new { Error = "The Orders API no longer has that event. It restarted, or the event aged out of the newest fifty." });
		}
		catch (HttpRequestException Error) when (Error.StatusCode == HttpStatusCode.BadRequest)
		{
			return BadRequest(new { Error = "That event carries no user token to try." });
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return BadGateway($"The Orders API could not try the token ({Error.Message}).");
		}
	}

	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Test(string Case, CancellationToken Cancel)
	{
		try
		{
			var Sent = await AuditLog.SendTestEventAsync(User, Case, Cancel);

			return Json(new { Ok = true, Sent.MessageId });
		}
		catch (HttpRequestException Error) when (Error.StatusCode == HttpStatusCode.BadRequest)
		{
			return BadRequest(new { Error = "Unknown test event." });
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return BadGateway($"The Orders API could not send the test event ({Error.Message}).");
		}
	}

	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Processing(bool Paused, CancellationToken Cancel)
	{
		try
		{
			var Status = await AuditLog.SetProcessingAsync(Paused, Cancel);

			return Json(new { Ok = true, Status?.Paused });
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return BadGateway($"The Reports Service did not answer ({Error.Message}).");
		}
	}

	private ObjectResult BadGateway(string Message) =>
		StatusCode(StatusCodes.Status502BadGateway, new { Error = Message });
}
