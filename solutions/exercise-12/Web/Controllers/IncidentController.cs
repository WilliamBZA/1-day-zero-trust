using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Web.Models.Auth;
using Web.Models.Configuration;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// The capstone's lab: lock a compromised account out, see which client certificate the Orders
/// API accepts and test it, compare the message-encryption keys both services hold, and find
/// the signing keys. Admin only, like the Token ledger.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class IncidentController(
	IOptions<JwtOptions> Options,
	OrdersApiClient Orders,
	ReportsApiClient Reports,
	JwtTokenService Tokens,
	IssuedTokenStore Ledger,
	KeyProbeService Probes,
	CertificateProbeService Certificates,
	IncidentLog Incidents) : Controller
{
	// The demo users DemoUserStore knows.
	private static readonly string[] Users = ["alice", "bob"];

	/// <summary>Upper bound for the calls one request makes, so a stopped service shows up as such within seconds.</summary>
	private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(6);

	public async Task<IActionResult> Index(CancellationToken Cancel)
	{
		// Read-only calls use a probe token: nothing is issued or recorded by looking at this page.
		Orders.SetToken(ProbeToken());

		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		var Certificate = await Orders.GetCertificateAsync(Limit.Token);
		var Encryption  = await Orders.GetEncryptionKeysAsync(Limit.Token);
		var SigningKeys = await Orders.GetKeysAsync(Limit.Token);
		var LastMessage = await ReadLastMessageAsync(Limit.Token);

		return View(new IncidentViewModel
		{
			Users               = Users,
			LockOuts            = [.. Incidents.LockOuts.Select(Attempt => LockOutRow.From(Attempt))],
			PresentedSubject    = Certificates.PresentedSubject,
			PresentedThumbprint = Certificates.PresentedThumbprint,
			PresentedExpires    = Certificates.PresentedExpires,
			PresentedPath       = Certificates.PresentedPath,
			RetiredExists       = Certificates.RetiredExists,
			RetiredPath         = Certificates.RetiredPath,
			Certificate         = Certificate,
			CertificateChecks   = [.. Incidents.CertificateChecks.Select(Check => CertificateCheckRow.From(Check))],
			EncryptionKeys      = Encryption,
			LastMessage         = LastMessage,
			WebSigningKeyId     = Options.Value.Keys.FirstOrDefault(Key => Key.IsActive)?.Id,
			OrdersApiKeys       = SigningKeys
		});
	}

	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> LockOut(string username, CancellationToken Cancel)
	{
		// Only the users the card offers.
		if (!Users.Contains(username))
			return RedirectToAction(nameof(Index));

		var Admin = User.Identity!.Name!;

		// The signed-in administrator's own token, exactly as the Orders page would send it.
		Orders.SetToken(CallerToken().AccessToken);

		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		try
		{
			var Result = await Orders.LockOutAsync(username, Limit.Token);

			Incidents.RecordLockOut(Admin, username, Result.Status, Result.Jti, Result.ExceptionType);

			// The Orders API has revoked it: stop handing that token out.
			if (Result.Status == StatusCodes.Status200OK && Result.Jti is not null)
				Ledger.MarkRevoked(Result.Jti);
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			Incidents.RecordLockOut(Admin, username, null, null, null);
		}

		return RedirectToAction(nameof(Index));
	}

	/// <summary>Presents a certificate with this app's subject and a key of its own.</summary>
	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> TestImpostor(CancellationToken Cancel)
	{
		using var Impostor = Certificates.CreateImpostor();

		await CheckAsync(CertificateCheck.Impostor, Impostor, Cancel);

		return RedirectToAction(nameof(Index));
	}

	/// <summary>Presents the certificate this app used before it was rotated.</summary>
	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> CheckRetired(CancellationToken Cancel)
	{
		if (Certificates.RetiredExists)
		{
			using var Retired = Certificates.LoadRetired();

			await CheckAsync(CertificateCheck.Retired, Retired, Cancel);
		}

		return RedirectToAction(nameof(Index));
	}

	private async Task CheckAsync(string Kind, X509Certificate2 Certificate, CancellationToken Cancel)
	{
		var Token = CallerToken().AccessToken;

		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		int? Status = null;
		var PinReported = false;

		try
		{
			// What the Orders API says it pins, read first so the verdict can say whether a pin applied.
			Orders.SetToken(Token);

			var Seen = await Orders.GetCertificateAsync(Limit.Token);
			PinReported = Seen.Seen?.PinnedThumbprint is not null;

			// GET /orders/me is the endpoint under the ServiceCertificate policy.
			Status = await Certificates.ProbeAsync(Certificate, Token, Limit.Token);
		}
		catch (Exception Error) when (ServiceFailure.IsUnreachable(Error))
		{
			Status = null;
		}

		Incidents.RecordCertificateCheck(Kind, Status, PinReported, Certificate.Thumbprint);
	}

	private async Task<LastDecryption> ReadLastMessageAsync(CancellationToken Cancel)
	{
		try
		{
			var Entries = await Reports.GetEntriesAsync(Cancel);

			var Latest = Entries
				.Where(Entry => Entry.KeyId is not null)
				.OrderByDescending(Entry => Entry.ProcessedAt)
				.FirstOrDefault();

			return new LastDecryption(true, Latest?.KeyId, Latest?.ProcessedAt);
		}
		catch (Exception Error) when (ServiceFailure.IsUnreachable(Error))
		{
			return new LastDecryption(false, null, null);
		}
	}

	/// <summary>A 60-second token signed by the active key; it is never registered in the ledger.</summary>
	private string ProbeToken()
	{
		var Key = Options.Value.Keys.First(Candidate => Candidate.IsActive);

		return Probes.CreateProbe(Options.Value, Key, User.Identity!.Name!, Roles());
	}

	/// <summary>The signed-in administrator's own token, the one the Orders page sends.</summary>
	private TokenResponse CallerToken() =>
		Tokens.GetOrCreateToken(new DemoUser(User.Identity!.Name!, string.Empty, Roles().ToList().AsReadOnly()));

	private IEnumerable<string> Roles() =>
		User.Claims.Where(Claim => Claim.Type == ClaimTypes.Role).Select(Claim => Claim.Value);
}

public sealed record class IncidentViewModel
{
	public required IReadOnlyList<string> Users { get; init; }
	public required IReadOnlyList<LockOutRow> LockOuts { get; init; }

	public required string PresentedSubject { get; init; }
	public required string PresentedThumbprint { get; init; }
	public required DateTimeOffset PresentedExpires { get; init; }
	public required string PresentedPath { get; init; }
	public required bool RetiredExists { get; init; }
	public required string RetiredPath { get; init; }
	public required CertificateResult Certificate { get; init; }
	public required IReadOnlyList<CertificateCheckRow> CertificateChecks { get; init; }

	public required EncryptionKeysResult EncryptionKeys { get; init; }
	public required LastDecryption LastMessage { get; init; }

	public string? WebSigningKeyId { get; init; }
	public required KeyListResult OrdersApiKeys { get; init; }
}

/// <summary>The key the Reports Service last decrypted with, when it last did, or that it is not reachable.</summary>
public sealed record class LastDecryption(bool Reachable, string? KeyId, DateTimeOffset? ProcessedAt);

/// <summary>One lock-out attempt in product words.</summary>
public sealed record class LockOutRow(DateTimeOffset At, string Username, string Outcome, string? Hint, bool Succeeded)
{
	public static LockOutRow From(LockOutAttempt Attempt) => Attempt.Status switch
	{
		StatusCodes.Status200OK => new(Attempt.At, Attempt.Username,
			$"Revoked token {(Attempt.Jti is { Length: >= 8 } Jti ? Jti[..8] : Attempt.Jti)} for {Attempt.Username}", null, true),
		StatusCodes.Status404NotFound => new(Attempt.At, Attempt.Username,
			$"No recent token on record for {Attempt.Username}",
			$"Open Orders as {Attempt.Username} first, then lock them out again. The Orders API forgets every recorded token when it restarts.", false),
		StatusCodes.Status501NotImplemented => new(Attempt.At, Attempt.Username,
			"Not implemented yet — the incident endpoint still answers 501 (TODO 3)", null, false),
		StatusCodes.Status500InternalServerError => new(Attempt.At, Attempt.Username,
			$"The Orders API failed (500){(Attempt.ExceptionType is null ? "" : " · " + Attempt.ExceptionType)}",
			Attempt.ExceptionType == "NotImplementedException" ? "RecentTokenStore still throws NotImplementedException — TODO 1." : null, false),
		null => new(Attempt.At, Attempt.Username, "Orders API not reachable", null, false),
		var Other => new(Attempt.At, Attempt.Username, $"The Orders API refused the lock-out ({Other})", null, false)
	};
}

/// <summary>One certificate check in product words.</summary>
public sealed record class CertificateCheckRow(DateTimeOffset At, string Kind, string Outcome, bool Accepted, string? Thumbprint)
{
	public static CertificateCheckRow From(CertificateCheck Check)
	{
		var Retired = Check.Kind == CertificateCheck.Retired;
		var NoPin   = Check.PinReported ? "" : "; no thumbprint is pinned yet";

		var Outcome = Check.Status switch
		{
			StatusCodes.Status200OK => Retired
				? $"Accepted (200) — the retired certificate still gets in{NoPin}"
				: $"Accepted (200) — any certificate with this subject gets in{NoPin}",
			StatusCodes.Status403Forbidden => Retired
				? "Rejected (403) — the retired certificate is no longer trusted"
				: "Rejected (403) — only the pinned certificate is accepted",
			StatusCodes.Status401Unauthorized => "Rejected (401) — the Orders API refused the token",
			null => "Orders API not reachable",
			var Other => $"Failed ({Other})"
		};

		return new(Check.At, Check.Kind, Outcome, Check.Status == StatusCodes.Status200OK, Check.Thumbprint);
	}
}
