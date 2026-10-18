using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Web.Models.Configuration;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Which key signs the tokens this Web app issues, which keys the Orders API trusts, and a
/// Test button that asks the Orders API about each one. Carried into the capstone, where it
/// proves a compromised key is retired. Admin only, like the Token ledger.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class SigningKeysController(
	IOptions<JwtOptions> Options,
	OrdersApiClient Orders,
	JwtTokenService Tokens,
	KeyProbeService Probes) : Controller
{
	private const string VerdictsKey = "KeyVerdicts";

	/// <summary>Upper bound for one call to the Orders API, so a stopped API shows up as such within seconds.</summary>
	private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(6);

	public async Task<IActionResult> Index(CancellationToken Cancel)
	{
		UseCallerToken();

		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		var Result   = await Orders.GetKeysAsync(Limit.Token);
		var Verdicts = ReadVerdicts();

		// Web's keys first, in configuration order; then keys only the Orders API knows.
		var Rows = Options.Value.Keys
			.Select(Key => BuildRow(Key.Id, Key.IsActive ? "Active" : "Standby", Result, Verdicts))
			.ToList();

		Rows.AddRange(Result.Keys
			.Where(Key => Rows.All(Existing => Existing.Id != Key.Id))
			.Select(Key => BuildRow(Key.Id, "—", Result, Verdicts)));

		return View(new SigningKeysViewModel
		{
			Rows      = Rows,
			ApiNotice = Notice(Result)
		});
	}

	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Test(string KeyId, CancellationToken Cancel)
	{
		var Key = Options.Value.Keys.FirstOrDefault(Candidate => Candidate.Id == KeyId);

		// Test is unavailable for keys this app does not hold.
		if (Key is null)
			return RedirectToAction(nameof(Index));

		UseCallerToken();

		var Roles = User.Claims.Where(Claim => Claim.Type == ClaimTypes.Role).Select(Claim => Claim.Value);
		var Probe = Probes.CreateProbe(Options.Value, Key, User.Identity!.Name!, Roles);

		string Text;

		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		try
		{
			// /api/keys validates the signature and records nothing, so a probe can never become
			// the "most recent token" the incident endpoint revokes (/orders/me would).
			var Status = (await Orders.ProbeAsync(Probe, "/api/keys", Limit.Token)).Status;
			Text = Status == StatusCodes.Status200OK ? $"Accepted ({Status})" : $"Rejected ({Status})";
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			Text = "Orders API not reachable";
		}

		var Verdicts = ReadVerdicts();
		Verdicts[Key.Id] = $"{Text} · {DateTime.Now:HH:mm:ss}";
		TempData[VerdictsKey] = JsonSerializer.Serialize(Verdicts);

		return RedirectToAction(nameof(Index));
	}

	private static KeyRow BuildRow(string Id, string Web, KeyListResult Result, Dictionary<string, string> Verdicts)
	{
		var Trusted = Result.Keys.Any(Key => Key.Id == Id);

		var Api = !Result.Reachable ? "Orders API not reachable"
			: Result.Refused ? $"Orders API rejected your token ({Result.Status})"
			: Result.Keys.Count == 0 ? "trusts no keys"
			: Trusted ? "Trusted"
			: "—";

		return new KeyRow
		{
			Id        = Id,
			Web       = Web,
			OrdersApi = Api,
			Trusted   = Trusted,
			CanTest   = Web != "—",
			Verdict   = Verdicts.GetValueOrDefault(Id)
		};
	}

	private static string? Notice(KeyListResult Result) =>
		!Result.Reachable ? $"The Orders API did not answer ({Result.Error}). Is it running?"
		: Result.Refused ? $"The Orders API refused GET /api/keys with {Result.Status}."
		: null;

	/// <summary>Last Test result per key. <c>Peek</c> keeps them across page refreshes.</summary>
	private Dictionary<string, string> ReadVerdicts() =>
		TempData.Peek(VerdictsKey) is string Json
			? JsonSerializer.Deserialize<Dictionary<string, string>>(Json) ?? []
			: [];

	/// <summary>The Orders API wants the signed-in user's own JWT, exactly like the Orders page sends.</summary>
	private void UseCallerToken()
	{
		var Roles = User.Claims
			.Where(Claim => Claim.Type == ClaimTypes.Role)
			.Select(Claim => Claim.Value)
			.ToList();

		var Token = Tokens.GetOrCreateToken(new DemoUser(User.Identity!.Name!, string.Empty, Roles.AsReadOnly()));
		Orders.SetToken(Token.AccessToken);
	}
}

public sealed record class SigningKeysViewModel
{
	public required IReadOnlyList<KeyRow> Rows { get; init; }

	/// <summary>Set when the Orders API could not give a key list at all.</summary>
	public string? ApiNotice { get; init; }
}

public sealed record class KeyRow
{
	public required string Id { get; init; }

	/// <summary><c>Active</c>, <c>Standby</c> or <c>—</c> when the Web app does not hold the key.</summary>
	public required string Web { get; init; }

	public required string OrdersApi { get; init; }
	public required bool Trusted { get; init; }
	public required bool CanTest { get; init; }
	public string? Verdict { get; init; }
}
