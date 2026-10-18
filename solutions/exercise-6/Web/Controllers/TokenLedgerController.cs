using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

[Authorize(Roles = "Admin")]
public sealed class TokenLedgerController : Controller
{
	private readonly IssuedTokenStore _ledger;
	private readonly OrdersApiClient _ordersClient;
	private readonly JwtTokenService _tokenService;
	private readonly OrdersOutcomeLog _outcomes;

	public TokenLedgerController(
		IssuedTokenStore ledger,
		OrdersApiClient ordersClient,
		JwtTokenService tokenService,
		OrdersOutcomeLog outcomes)
	{
		_ledger       = ledger;
		_ordersClient = ordersClient;
		_tokenService = tokenService;
		_outcomes     = outcomes;
	}

	public IActionResult Index()
	{
		var Revokes = _outcomes.Revokes;
		var Checks  = _outcomes.Checks;

		IReadOnlyList<LedgerRow> Rows =
		[
			.. _ledger.All.Select(Token => new LedgerRow(
				Token,
				Revokes.FirstOrDefault(Revoke => Revoke.Jti == Token.Jti),
				Checks.FirstOrDefault(Check => Check.Jti == Token.Jti)))
		];

		return View(Rows);
	}

	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Revoke(string jti, CancellationToken Cancel)
	{
		var Entry = _ledger.All.FirstOrDefault(t => t.Jti == jti);
		if (Entry is null)
			return NotFound();

		var Username = User.Identity!.Name!;
		var Roles    = User.Claims
			.Where(c => c.Type == ClaimTypes.Role)
			.Select(c => c.Value)
			.ToList();

		var AdminToken = _tokenService.GetOrCreateToken(new DemoUser(Username, string.Empty, Roles.AsReadOnly()));
		_ordersClient.SetToken(AdminToken.AccessToken);

		try
		{
			var Result = await _ordersClient.RevokeAsync(Entry.RawToken, Cancel);

			_outcomes.RecordRevoke(jti, Result.Status, Result.ExceptionType);

			// Only the Orders API's own 200 makes a token Revoked in the ledger.
			if (Result.Status == StatusCodes.Status200OK)
				_ledger.MarkRevoked(jti);
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			_outcomes.RecordRevoke(jti, null, null);
		}

		return RedirectToAction(nameof(Index));
	}

	/// <summary>Sends this exact token to both endpoints and keeps the two verdicts.</summary>
	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Check(string jti, CancellationToken Cancel)
	{
		var Entry = _ledger.All.FirstOrDefault(t => t.Jti == jti);
		if (Entry is null)
			return NotFound();

		var Orders = await ProbeAsync(Entry.RawToken, "/orders", Cancel);
		var Me     = await ProbeAsync(Entry.RawToken, "/orders/me", Cancel);

		_outcomes.RecordCheck(jti, Orders, Me);

		return RedirectToAction(nameof(Index));
	}

	private async Task<ProbeVerdict> ProbeAsync(string RawToken, string Path, CancellationToken Cancel)
	{
		try
		{
			var Result = await _ordersClient.ProbeAsync(RawToken, Path, Cancel);

			return new ProbeVerdict(Result.Status, Result.ExceptionType);
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return new ProbeVerdict(null, null);
		}
	}
}

/// <summary>One ledger line: the token, the last answer to Revoke and the last Check.</summary>
public sealed record class LedgerRow(IssuedToken Token, RevokeOutcome? Revoke, CheckOutcome? Check);
