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

	public TokenLedgerController(
		IssuedTokenStore ledger,
		OrdersApiClient ordersClient,
		JwtTokenService tokenService)
	{
		_ledger       = ledger;
		_ordersClient = ordersClient;
		_tokenService = tokenService;
	}

	public IActionResult Index() => View(_ledger.All);

	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Revoke(string jti)
	{
		var entry = _ledger.All.FirstOrDefault(t => t.Jti == jti);
		if (entry is null)
			return NotFound();

		var username = User.Identity!.Name!;
		var roles    = User.Claims
			.Where(c => c.Type == ClaimTypes.Role)
			.Select(c => c.Value)
			.ToList();

		var adminToken = _tokenService.GetOrCreateToken(new DemoUser(username, string.Empty, roles.AsReadOnly()));
		_ordersClient.SetToken(adminToken.AccessToken);
		await _ordersClient.RevokeAsync(entry.RawToken);

		return RedirectToAction(nameof(Index));
	}
}
