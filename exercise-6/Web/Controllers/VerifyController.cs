using System.IdentityModel.Tokens.Jwt;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Tells the attendee whether each TODO of this exercise behaves correctly. It only
/// summarises what the Token ledger and the Orders page already observed; there is nothing to operate here.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class VerifyController(IssuedTokenStore Ledger, OrdersOutcomeLog Outcomes) : Controller
{
	private const string Done    = "done";
	private const string NotDone = "notDone";
	private const string Unknown = "unknown";

	private static readonly TodoHeading[] Headings =
	[
		new("1",  "Add a jti claim to every token"),
		new("2a", "Persist a revoked token id"),
		new("2b", "Report whether a token id is revoked"),
		new("3a", "Reject revoked tokens on /orders"),
		new("3b", "Reject revoked tokens on /orders/me")
	];

	public IActionResult Index() => View(Headings);

	/// <summary>Polled by the Verify page and by the chips on the Exercise page.</summary>
	[HttpGet]
	public IActionResult Status()
	{
		var Link = Url.Action("Index", "TokenLedger")!;

		return Json(new
		{
			Exercise = 6,
			Todos    = new[]
			{
				JtiIssued(Link),
				RevokeStored(Link),
				IsRevokedAnswers(Link),
				CheckVerdict("3a", Headings[3].Title, "/orders", Check => Check.Orders, Link),
				CheckVerdict("3b", Headings[4].Title, "/orders/me", Check => Check.Me, Link)
			},
			At       = DateTimeOffset.UtcNow
		});
	}

	// TODO 1 — the token the user is on carries a jti claim.
	private TodoStatus JtiIssued(string Link)
	{
		var Title = Headings[0].Title;
		var Mine  = Ledger.All.FirstOrDefault(Token => Token.Username == User.Identity!.Name);

		if (Mine is null)
			return new("1", Title, Unknown, "No token has been issued in this run yet. Open Orders or the Token ledger, then check back.", Link);

		string? Jti;

		try
		{
			Jti = new JwtSecurityTokenHandler().ReadJwtToken(Mine.RawToken).Id;
		}
		catch (ArgumentException)
		{
			Jti = null;
		}

		return string.IsNullOrEmpty(Jti)
			? new("1", Title, NotDone,
				"The current token has no jti claim. Add one in JwtTokenService.CreateToken, restart the Web app and open Orders again to mint a new token.",
				Link)
			: new("1", Title, Done, $"The current token carries a jti ({Jti[..Math.Min(8, Jti.Length)]}…).", Link);
	}

	// TODO 2a — Revoke stores the id.
	private TodoStatus RevokeStored(string Link)
	{
		var Title = Headings[1].Title;
		var Last  = Outcomes.Revokes.FirstOrDefault();

		if (Last is null)
			return new("2a", Title, Unknown, "No token has been revoked yet. Press Revoke on a row of the Token ledger.", Link);

		return Last switch
		{
			{ Status: 200 } => new("2a", Title, Done, "The Orders API accepted the last Revoke and stored the token id.", Link),
			{ Status: 500, ExceptionType: "NotImplementedException" } => new("2a", Title, NotDone,
				"The last Revoke ended with RevokedTokenStore threw NotImplementedException. Implement Revoke in RevokedTokenStore and restart the Orders API.",
				Link),
			{ Status: 400 } => new("2a", Title, Unknown,
				"The Orders API refused the last Revoke with 400 because the token has no jti: finish TODO 1 first, then revoke a new token.",
				Link),
			{ Status: null } => new("2a", Title, Unknown, "The Orders API did not answer the last Revoke.", Link),
			_ => new("2a", Title, Unknown, $"The last Revoke was answered {Last.Status}; that says nothing about the store.", Link)
		};
	}

	// The revoked tokens this run knows about, newest revocation first.
	private List<IssuedToken> Revoked() =>
		[.. Ledger.All.Where(Token => Token.RevokedAt is not null).OrderByDescending(Token => Token.RevokedAt)];

	// TODO 2b — IsRevoked answers: a Check of a revoked token is refused with 401, not with a 500.
	private TodoStatus IsRevokedAnswers(string Link)
	{
		var Title         = Headings[2].Title;
		var RevokedTokens = Revoked();
		var Jtis          = RevokedTokens.Select(Token => Token.Jti).ToHashSet();
		var Checks        = Outcomes.Checks.Where(Check => Jtis.Contains(Check.Jti)).ToList();

		if (Checks.Any(Check => Check.Orders.Status == 401 || Check.Me.Status == 401))
			return new("2b", Title, Done, "A Check of a revoked token was refused with 401, so IsRevoked answers.", Link);

		var Broken = Checks.Any(Check => IsNotImplemented(Check.Orders) || IsNotImplemented(Check.Me));

		// Orders views after the first revocation count too: the 3a check calls IsRevoked on every view.
		var Since = RevokedTokens.Count > 0 ? RevokedTokens.Min(Token => Token.RevokedAt)!.Value : (DateTime?)null;

		if (!Broken && Since is { } From)
			Broken = Outcomes.All.Any(View => View.ExceptionType == "NotImplementedException" && View.At.UtcDateTime >= From);

		if (Broken)
			return new("2b", Title, NotDone,
				"A request after the revocation ended with RevokedTokenStore threw NotImplementedException: implement IsRevoked and restart the Orders API.",
				Link);

		return new("2b", Title, Unknown,
			RevokedTokens.Count == 0
				? "No token has been revoked yet, so there is nothing to ask about. Revoke one, then press Check."
				: "A revoked token has not been checked yet. Press Check on its row of the Token ledger.",
			Link);
	}

	private static bool IsNotImplemented(ProbeVerdict Probe) => Probe is { Status: 500, ExceptionType: "NotImplementedException" };

	// TODO 3a and 3b — one endpoint each refuses a revoked token.
	private TodoStatus CheckVerdict(string Key, string Title, string Path, Func<CheckOutcome, ProbeVerdict> Pick, string Link)
	{
		var Jtis  = Revoked().Select(Token => Token.Jti).ToHashSet();
		var Check = Outcomes.Checks.FirstOrDefault(Entry => Jtis.Contains(Entry.Jti));

		if (Check is null)
			return new(Key, Title, Unknown,
				$"No revoked token has been checked yet. Revoke a token, then press Check: {Path} must answer 401.",
				Link);

		var Probe = Pick(Check);

		return Probe.Status switch
		{
			401 => new(Key, Title, Done, $"{Path} refused the revoked token with 401.", Link),
			>= 200 and < 300 => new(Key, Title, NotDone,
				$"{Path} still answered {Probe.Status} for a revoked token. Add the revocation check to that handler.",
				Link),
			500 => new(Key, Title, Unknown,
				$"{Path} answered 500{(Probe.ExceptionType is null ? "" : " · " + Probe.ExceptionType)}: finish TODOs 2a and 2b first.",
				Link),
			null => new(Key, Title, Unknown, $"{Path} did not answer the last Check.", Link),
			_ => new(Key, Title, Unknown, $"{Path} answered {Probe.Status} to the last Check.", Link)
		};
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(string Key, string Title, string State, string Detail, string Link);

/// <summary>A TODO as the Verify page lists it.</summary>
public sealed record class TodoHeading(string Key, string Title);
