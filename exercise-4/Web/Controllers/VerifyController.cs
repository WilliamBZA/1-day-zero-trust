using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Tells the attendee whether each TODO of this exercise behaves correctly. It probes the
/// Orders API as alice, as bob and anonymously (calls that publish nothing and record nothing)
/// and reads the Web app's own attributes in-process; there is nothing to operate here.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class VerifyController(OrdersApiClient Orders, JwtTokenService Tokens) : Controller
{
	private const string Done    = "done";
	private const string NotDone = "notDone";
	private const string Unknown = "unknown";

	private static readonly TodoHeading[] Headings =
	[
		new("1", "Define the authorization policies"),
		new("2", "Apply the named policies to the endpoints"),
		new("3", "Restrict the Orders page to administrators")
	];

	public IActionResult Index() => View(Headings);

	/// <summary>Polled by the Verify page and by the chips on the Exercise page.</summary>
	[HttpGet]
	public async Task<IActionResult> Status(CancellationToken Cancel)
	{
		var Link = Url.Action("Index", "Orders")!;

		var Alice = Tokens.CreateToken(new DemoUser("alice", string.Empty, ["Admin"])).AccessToken;
		var Bob   = Tokens.CreateToken(new DemoUser("bob", string.Empty, ["User"])).AccessToken;

		var Anonymous = await TryProbeAsync(null, "/orders", Cancel);
		var BobAll    = await TryProbeAsync(Bob, "/orders", Cancel);
		var BobMe     = await TryProbeAsync(Bob, "/orders/me", Cancel);
		var AliceAll  = await TryProbeAsync(Alice, "/orders", Cancel);
		var AliceMe   = await TryProbeAsync(Alice, "/orders/me", Cancel);

		return Json(new
		{
			Exercise = 4,
			Todos    = new[]
			{
				PoliciesDefined(Anonymous, BobAll, BobMe, Link),
				PoliciesApplied(BobAll, BobMe, AliceAll, AliceMe, Link),
				ControllerRestricted(Link)
			},
			At       = DateTimeOffset.UtcNow
		});
	}

	private async Task<ProbeResult?> TryProbeAsync(string? Token, string Path, CancellationToken Cancel)
	{
		try
		{
			return await Orders.ProbeAsync(Token, Path, Cancel);
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return null;
		}
	}

	private static bool IsPolicyNotFound(ProbeResult? Probe) =>
		Probe is { Status: 500 } && Probe.Body?.Contains("was not found", StringComparison.OrdinalIgnoreCase) == true;

	// TODO 1 — AddAuthorization defines the fallback policy and the two named policies.
	private static TodoStatus PoliciesDefined(ProbeResult? Anonymous, ProbeResult? BobAll, ProbeResult? BobMe, string Link)
	{
		var Title = Headings[0].Title;

		if (Anonymous is null || BobAll is null)
			return new("1", Title, Unknown, "The Orders API did not answer. Start it, then check back.", Link);

		if (Anonymous.Status == 200)
			return new("1", Title, NotDone,
				"An anonymous call to GET /orders returned the orders: the stub dropped the fallback policy. Require an authenticated user by default.",
				Link);

		if (IsPolicyNotFound(BobAll))
			return new("1", Title, NotDone,
				"TODO 2 names a policy that TODO 1 does not define (the Orders API answered 500, \"policy not found\"). Add both named policies in AddAuthorization.",
				Link);

		if (Anonymous.Status == 401 && BobAll.Status == 403 && BobMe?.Status == 200)
			return new("1", Title, Done,
				"An anonymous call gets 401, bob gets 403 on /orders and 200 on /orders/me: the policies exist and are enforced.",
				Link);

		if (BobAll.Status == 200)
			return new("1", Title, Unknown,
				"bob reaches /orders, so no named policy is enforced yet and TODO 1 cannot be told apart from TODO 2. Apply the policies (TODO 2) and check again.",
				Link);

		return new("1", Title, Unknown, $"The probes were answered {Anonymous.Status} (anonymous) and {BobAll.Status} (bob on /orders).", Link);
	}

	// TODO 2 — the endpoints use the named policies: the Admin-only list refuses bob, the read endpoint does not.
	private static TodoStatus PoliciesApplied(ProbeResult? BobAll, ProbeResult? BobMe, ProbeResult? AliceAll, ProbeResult? AliceMe, string Link)
	{
		var Title = Headings[1].Title;

		if (BobAll is null || BobMe is null || AliceAll is null || AliceMe is null)
			return new("2", Title, Unknown, "The Orders API did not answer. Start it, then check back.", Link);

		if (BobAll.Status == 200)
			return new("2", Title, NotDone,
				"bob reached /orders: the endpoint only requires an authenticated user. Apply the AdminOnly policy to /orders and ApiRead to /orders/me.",
				Link);

		if (BobAll.Status == 500)
			return new("2", Title, Unknown, "The Orders API answered 500 to bob's call; finish TODO 1 first.", Link);

		if (BobAll.Status == 403 && BobMe.Status == 200 && AliceAll.Status == 200 && AliceMe.Status == 200)
			return new("2", Title, Done,
				"bob gets 403 on /orders and 200 on /orders/me; alice gets 200 on both.",
				Link);

		return new("2", Title, Unknown,
			$"The probes were answered bob {BobAll.Status}/{BobMe.Status}, alice {AliceAll.Status}/{AliceMe.Status}.",
			Link);
	}

	// TODO 3 — the Web app's Orders controller carries an Admin role requirement.
	private static TodoStatus ControllerRestricted(string Link)
	{
		var Title = Headings[2].Title;

		var Restricted = typeof(OrdersController)
			.GetCustomAttributes(typeof(AuthorizeAttribute), inherit: true)
			.Cast<AuthorizeAttribute>()
			.Any(Attribute => Attribute.Roles?.Split(',').Select(Role => Role.Trim()).Contains("Admin") == true);

		return Restricted
			? new("3", Title, Done, "OrdersController requires the Admin role, so bob never reaches the Orders API from the Web app.", Link)
			: new("3", Title, NotDone,
				"OrdersController only requires a signed-in user, so bob's request is forwarded to the Orders API before it is refused. Restrict the controller to the Admin role.",
				Link);
	}
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(string Key, string Title, string State, string Detail, string Link);

/// <summary>A TODO as the Verify page lists it.</summary>
public sealed record class TodoHeading(string Key, string Title);
