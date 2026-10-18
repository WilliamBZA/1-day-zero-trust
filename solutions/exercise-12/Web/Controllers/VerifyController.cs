using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Web.Models.Configuration;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Tells the attendee whether each TODO of this exercise behaves correctly. It only summarises
/// what the Incident response page, the Token ledger and the Orders page already observed, plus
/// one read-only call to <c>GET /api/debug/cert</c>. It never calls <c>/orders</c> or
/// <c>/orders/me</c>, so keeping this page open records no token and revokes nothing.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class VerifyController(
	IncidentLog Incidents,
	OrdersApiClient Orders,
	KeyProbeService Probes,
	IOptions<JwtOptions> Options,
	CertificateProbeService Certificates) : Controller
{
	private const string Done    = "done";
	private const string NotDone = "notDone";
	private const string Unknown = "unknown";

	private const string NotImplemented = "NotImplementedException";

	/// <summary>Upper bound for the one call to the Orders API, so a stopped API shows up as such within seconds.</summary>
	private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(6);

	private static readonly TodoHeading[] Headings =
	[
		new("1", "Implement RecentTokenStore"),
		new("2", "Record the token on every request"),
		new("3", "Implement the incident endpoint"),
		new("4", "Pin the client certificate thumbprint")
	];

	public IActionResult Index() => View(Headings);

	/// <summary>Polled by the Verify page and by the chips on the Exercise page.</summary>
	[HttpGet]
	public async Task<IActionResult> Status(CancellationToken Cancel)
	{
		var Incident   = Url.Action("Index", "Incident")!;
		var OrdersPage = Url.Action("Index", "Orders")!;

		var Certificate = await ReadCertificateAsync(Cancel);

		return Json(new
		{
			Exercise = 12,
			Todos    = new[]
			{
				StoreImplemented(Incident, OrdersPage),
				TokenRecorded(Incident),
				EndpointImplemented(Incident),
				ThumbprintPinned(Certificate, Incident)
			},
			At       = DateTimeOffset.UtcNow
		});
	}

	// TODO 1 — RecentTokenStore stores and returns the latest token per user.
	private TodoStatus StoreImplemented(string Incident, string OrdersLink)
	{
		var Title = Headings[0].Title;

		// The newest lock-out that reached the store: it answered (200 or 404) or threw.
		var Answered = Incidents.LockOuts.FirstOrDefault(Entry =>
			Entry.Status is StatusCodes.Status200OK or StatusCodes.Status404NotFound
			|| (Entry.Status == StatusCodes.Status500InternalServerError && Entry.ExceptionType == NotImplemented));

		// The newest Orders view that threw from Record.
		var Failed = Incidents.Orders.FirstOrDefault(View => View.ExceptionType == NotImplemented);

		if (Failed is not null && (Answered is null || Failed.At > Answered.At))
			return new("1", Title, NotDone,
				"The last Orders view failed with NotImplementedException: RecentTokenStore.Record still throws. Implement the store (TODO 1), restart the Orders API and open Orders again.",
				OrdersLink);

		if (Answered is { Status: StatusCodes.Status500InternalServerError })
			return new("1", Title, NotDone,
				"The last lock-out failed with NotImplementedException: RecentTokenStore.TryGet still throws. Implement the store (TODO 1), restart the Orders API and lock out again.",
				Incident);

		if (Answered is not null)
			return new("1", Title, Done,
				"The incident endpoint asked RecentTokenStore for a user's token and got an answer, not an exception.", Incident);

		return new("1", Title, Unknown,
			"Nothing has called the store yet. Open Orders, then lock the user out on the Incident response page: the store is read there.",
			Incident);
	}

	// TODO 2 — GetAllOrders and GetMyOrders record the caller's jti after the revocation check.
	private TodoStatus TokenRecorded(string Incident)
	{
		var Title = Headings[1].Title;

		// The newest lock-out that says something about recording: a 200 or a 404 for a user
		// who had been to the Orders page before it.
		foreach (var LockOut in Incidents.LockOuts)
		{
			if (LockOut.Status is not (StatusCodes.Status200OK or StatusCodes.Status404NotFound))
				continue;

			// A view that reached the Orders API's handler: it answered 200, or failed after the revocation check.
			var View = Incidents.Orders.FirstOrDefault(Entry =>
				Entry.User == LockOut.Username
				&& Entry.At <= LockOut.At
				&& (Entry.Status == StatusCodes.Status200OK || Entry.Status >= StatusCodes.Status500InternalServerError));

			if (View is null)
				continue;

			return LockOut.Status == StatusCodes.Status200OK
				? new("2", Title, Done,
					$"{LockOut.Username} viewed Orders at {View.At.ToLocalTime():HH:mm:ss} and the lock-out found that token, so the request recorded it.", Incident)
				: new("2", Title, NotDone,
					$"{LockOut.Username} viewed Orders at {View.At.ToLocalTime():HH:mm:ss}, but the lock-out found no token on record. Record the jti after the revocation check in both handlers (TODO 2). If you restarted the Orders API since that view, open Orders again and lock out again.",
					Incident);
		}

		return new("2", Title, Unknown,
			"Open Orders as the user, then lock the same user out on the Incident response page: the lock-out finds the token only if the request recorded it.",
			Incident);
	}

	// TODO 3 — POST /api/security/incident revokes a user's most recent token.
	private TodoStatus EndpointImplemented(string Incident)
	{
		var Title   = Headings[2].Title;
		var LockOut = Incidents.LockOuts.FirstOrDefault();

		if (LockOut is null)
			return new("3", Title, Unknown,
				"No lock-out has been attempted yet. Open Orders as the user, then lock them out on the Incident response page.", Incident);

		return LockOut.Status switch
		{
			StatusCodes.Status501NotImplemented => new("3", Title, NotDone,
				"The incident endpoint still answers 501. Replace Results.StatusCode(501) in OrdersApi/Program.cs, restart the Orders API and lock out again.",
				Incident),
			StatusCodes.Status200OK => new("3", Title, Done,
				$"The endpoint revoked {LockOut.Username}'s most recent token ({LockOut.Jti?[..Math.Min(8, LockOut.Jti.Length)]}).", Incident),
			StatusCodes.Status404NotFound => new("3", Title, Done,
				$"The endpoint looked {LockOut.Username} up and found no token on record, as it should for a user the Orders API has not seen.", Incident),
			StatusCodes.Status500InternalServerError => new("3", Title, Unknown,
				LockOut.ExceptionType == NotImplemented
					? "The endpoint failed with NotImplementedException: RecentTokenStore.TryGet throws (TODO 1). Implement the store first."
					: $"The endpoint failed (500){(LockOut.ExceptionType is null ? "" : " · " + LockOut.ExceptionType)}. Read the Orders API's console.",
				Incident),
			null => new("3", Title, Unknown, "The Orders API did not answer the last lock-out. Is it running?", Incident),
			_ => new("3", Title, Unknown,
				$"The Orders API refused the last lock-out ({LockOut.Status}): the call needs an administrator's token.", Incident)
		};
	}

	// TODO 4 — only the pinned certificate gets in.
	private TodoStatus ThumbprintPinned(CertificateResult Certificate, string Incident)
	{
		var Title  = Headings[3].Title;
		var Pinned = Certificate.Seen?.PinnedThumbprint;

		if (!Certificate.Reachable)
			return new("4", Title, Unknown, "The Orders API did not answer, so its pinned thumbprint cannot be read. Is it running?", Incident);

		if (Certificate.Refused || Certificate.Seen is null)
			return new("4", Title, Unknown, $"The Orders API refused GET /api/debug/cert ({Certificate.Status}).", Incident);

		if (Pinned is null)
			return new("4", Title, Unknown,
				"No thumbprint is pinned yet, so there is nothing to enforce. Rotate the certificate (Phase 6): keep a copy of Web/certs/web-client.pfx as old-web-client.pfx, delete the original, restart, put the new thumbprint in Mtls:AllowedThumbprint in OrdersApi/appsettings.json and restart the Orders API.",
				Incident);

		var Mismatch = Certificate.Seen.PinMatches
			? ""
			: $" The pinned thumbprint is not this app's certificate ({Certificates.PresentedThumbprint[..Math.Min(8, Certificates.PresentedThumbprint.Length)]}…), so the Orders page is refused too: pin the thumbprint of {Certificates.PresentedPath}.";

		var Impostor = Incidents.CertificateChecks.FirstOrDefault(Check => Check.Kind == CertificateCheck.Impostor);

		if (Impostor is null || !Impostor.PinReported)
			return new("4", Title, Unknown,
				"A thumbprint is pinned. Press Test impostor certificate on the Incident response page to see whether a copy with the same subject gets in." + Mismatch,
				Incident);

		return Impostor.Status switch
		{
			StatusCodes.Status403Forbidden => new("4", Title, Done,
				"The impostor certificate (same subject, new key) was refused with 403: only the pinned certificate gets in." + Mismatch, Incident),
			StatusCodes.Status200OK => new("4", Title, NotDone,
				"The impostor certificate was accepted although a thumbprint is pinned. Compare ctx.ClientCertificate.Thumbprint with Mtls:AllowedThumbprint in OnCertificateValidated (TODO 4), restart the Orders API and test again." + Mismatch,
				Incident),
			null => new("4", Title, Unknown, "The Orders API did not answer the last impostor test." + Mismatch, Incident),
			_ => new("4", Title, Unknown, $"The last impostor test answered {Impostor.Status}, which says nothing about the pin." + Mismatch, Incident)
		};
	}

	/// <summary>What the Orders API says about the certificate, asked with a probe token that is never recorded.</summary>
	private async Task<CertificateResult> ReadCertificateAsync(CancellationToken Cancel)
	{
		var Roles = User.Claims.Where(Claim => Claim.Type == ClaimTypes.Role).Select(Claim => Claim.Value);
		var Key   = Options.Value.Keys.First(Candidate => Candidate.IsActive);

		Orders.SetToken(Probes.CreateProbe(Options.Value, Key, User.Identity!.Name!, Roles));

		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		return await Orders.GetCertificateAsync(Limit.Token);
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(string Key, string Title, string State, string Detail, string Link);

/// <summary>A TODO as the Verify page lists it.</summary>
public sealed record class TodoHeading(string Key, string Title);
