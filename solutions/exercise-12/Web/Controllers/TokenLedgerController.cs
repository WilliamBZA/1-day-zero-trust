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
	private readonly IncidentLog _incidents;

	public TokenLedgerController(
		IssuedTokenStore ledger,
		OrdersApiClient ordersClient,
		JwtTokenService tokenService,
		IncidentLog incidents)
	{
		_ledger       = ledger;
		_ordersClient = ordersClient;
		_tokenService = tokenService;
		_incidents    = incidents;
	}

	public IActionResult Index()
	{
		IReadOnlyList<LedgerRow> Rows =
		[
			.. _ledger.All.Select(Token => new LedgerRow(Token, _incidents.TokenCheckFor(Token.Jti)))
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

		var Result = await _ordersClient.RevokeAsync(Entry.RawToken, Cancel);

		// Only the Orders API's own 200 makes a token Revoked in the ledger, and a revoked
		// token is not handed out again: the next request gets a fresh one.
		if (Result.Status == StatusCodes.Status200OK)
			_ledger.MarkRevoked(jti);

		return RedirectToAction(nameof(Index));
	}

	/// <summary>
	/// Sends this exact token to <c>GET /orders/me</c>, where both the revocation check and the
	/// certificate policy live, and keeps the verdict for the row.
	/// </summary>
	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Check(string jti, CancellationToken Cancel)
	{
		var Entry = _ledger.All.FirstOrDefault(t => t.Jti == jti);
		if (Entry is null)
			return NotFound();

		int? Status;

		try
		{
			Status = (await _ordersClient.ProbeAsync(Entry.RawToken, "/orders/me", Cancel)).Status;
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			Status = null;
		}

		_incidents.RecordTokenCheck(jti, Status);

		return RedirectToAction(nameof(Index));
	}
}

/// <summary>One ledger line: the token and the Orders API's verdict the last time Check was pressed.</summary>
public sealed record class LedgerRow(IssuedToken Token, TokenCheck? Check);
