using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Web.Models.Configuration;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Tells the attendee whether each TODO of this exercise behaves correctly. It only
/// summarises what the JWT browser and the Signing keys page already observe.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class VerifyController(
	IOptions<JwtOptions> Options,
	OrdersApiClient Orders,
	JwtTokenService Tokens,
	KeyProbeService Probes) : Controller
{
	private const string Done    = "done";
	private const string NotDone = "notDone";
	private const string Unknown = "unknown";

	/// <summary>Upper bound for the calls one status refresh makes to the Orders API.</summary>
	private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(8);

	private static readonly string[] Titles =
	[
		"Issue tokens with a kid header",
		"Implement the KeyStore",
		"Validate against every key in the store"
	];

	public IActionResult Index() => View(Titles);

	/// <summary>Polled by the Verify page and by the chips on the Exercise page.</summary>
	[HttpGet]
	public async Task<IActionResult> Status(CancellationToken Cancel)
	{
		var Roles = User.Claims
			.Where(Claim => Claim.Type == ClaimTypes.Role)
			.Select(Claim => Claim.Value)
			.ToList();

		var Current = Tokens.GetOrCreateToken(new DemoUser(User.Identity!.Name!, string.Empty, Roles.AsReadOnly()));
		Orders.SetToken(Current.AccessToken);

		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		var Keys = await Orders.GetKeysAsync(Limit.Token);

		return Json(new
		{
			Exercise = 8,
			Todos    = new[]
			{
				IssuedWithKid(Current.AccessToken),
				KeyStoreLoaded(Keys, ViewHelpers.KeyId(Current.AccessToken)),
				await ValidatesEveryKey(Keys, Roles, Limit.Token)
			},
			At = DateTimeOffset.UtcNow
		});
	}

	// TODO 1 — the Web app stamps the active key's id into the token header.
	private TodoStatus IssuedWithKid(string RawToken)
	{
		var Link   = Url.Action("Index", "JwtBrowser")!;
		var Kid    = ViewHelpers.KeyId(RawToken);
		var Active = Options.Value.Keys.FirstOrDefault(Key => Key.IsActive);

		if (Active is null)
			return new(1, Titles[0], NotDone, "The Web app's Jwt:Keys has no active key. Mark one key IsActive: true in appsettings.json.", Link);

		if (Kid is null)
			return new(1, Titles[0], NotDone,
				"The token header has no kid. Sign with the active key from Jwt:Keys and set KeyId on its SymmetricSecurityKey in JwtTokenService.CreateToken, then restart the Web app.",
				Link);

		if (Kid == Active.Id)
			return new(1, Titles[0], Done, $"The current token's header carries kid {Kid}, the active key.", Link);

		return new(1, Titles[0], NotDone,
			$"The token header says kid {Kid}, but the active key in Jwt:Keys is {Active.Id}. Restart the Web app so a fresh token is issued with the active key.",
			Link);
	}

	// TODO 2 — the Orders API's KeyStore reads Jwt:Keys.
	private TodoStatus KeyStoreLoaded(KeyListResult Keys, string? SignedWith)
	{
		var Link = Url.Action("Index", "SigningKeys")!;

		if (!Keys.Reachable)
			return new(2, Titles[1], Unknown,
				$"The Orders API is not reachable ({Keys.Error}). If TODO 2 is done, check its console: a case-sensitive IsActive comparison in the KeyStore throws at startup, and the API never comes up.",
				Link);

		if (Keys.Refused)
			return new(2, Titles[1], Unknown,
				$"The Orders API answered {Keys.Status} to GET /api/keys, so it refused the token this page sent (signed with {SignedWith ?? "no kid"}). Check that the Orders API trusts the key that signed it: TODO 3 validates against the whole list, and the key must be in its Jwt:Keys.",
				Link);

		if (Keys.Keys.Count == 0)
			return new(2, Titles[1], NotDone,
				"The Orders API trusts no keys: GET /api/keys returned an empty list. Read Jwt:Keys into AllKeys and set ActiveKeyId in KeyStore, then restart the Orders API.",
				Link);

		var ActiveCount = Keys.Keys.Count(Key => Key.IsActive);

		if (ActiveCount != 1)
			return new(2, Titles[1], NotDone,
				$"The Orders API trusts {Keys.Keys.Count} key(s) but {ActiveCount} are marked active. ActiveKeyId should be the Id of the one entry whose IsActive is true.",
				Link);

		var Active = Keys.Keys.First(Key => Key.IsActive).Id;

		return new(2, Titles[1], Done, $"The Orders API trusts {Keys.Keys.Count} key(s); the active one is {Active}.", Link);
	}

	// TODO 3 — the Orders API validates against the whole list. Only a key that differs
	// from the legacy single key can tell the two paths apart, so only those are probed.
	private async Task<TodoStatus> ValidatesEveryKey(KeyListResult Keys, List<string> Roles, CancellationToken Cancel)
	{
		var Link       = Url.Action("Index", "SigningKeys")!;
		var Candidates = Options.Value.Keys.Where(Key => Key.Value != Options.Value.SigningKey).ToList();

		if (Candidates.Count == 0)
			return new(3, Titles[2], Unknown,
				"With one key, the old and new validation paths agree, so nothing can prove TODO 3 yet. Run the rotation drill on the Signing keys page: add a second key to both apps, restart, and press Test.",
				Link);

		if (!Keys.Reachable)
			return new(3, Titles[2], Unknown, $"The Orders API is not reachable ({Keys.Error}), so no probe could be sent.", Link);

		List<string> Accepted = [];
		List<string> Rejected = [];

		foreach (var Key in Candidates)
		{
			var Probe = Probes.CreateProbe(Options.Value, Key, User.Identity!.Name!, Roles);

			try
			{
				var Status = await Orders.ProbeAsync(Probe, Cancel);
				(Status == StatusCodes.Status200OK ? Accepted : Rejected).Add($"{Key.Id} ({Status})");
			}
			catch (Exception Error) when (ServiceFailure.IsUnreachable(Error))
			{
				return new(3, Titles[2], Unknown, $"The Orders API did not answer a probe ({Error.Message}).", Link);
			}
		}

		if (Accepted.Count > 0)
			return new(3, Titles[2], Done,
				$"The Orders API accepted a token signed by {string.Join(", ", Accepted)}, a key that is not the legacy signing key: it validates against the whole key list.",
				Link);

		return new(3, Titles[2], NotDone,
			$"The Orders API rejected a token signed by {string.Join(", ", Rejected)}. Is TODO 3 done, and was the Orders API restarted after the key was added to its appsettings.json?",
			Link);
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(int Number, string Title, string State, string Detail, string Link);
