using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// Tells the attendee whether each TODO of this exercise behaves correctly. It probes the
/// Orders API with calls that publish nothing and record nothing, and inspects the Web app's own
/// configuration in-process; there is nothing to operate here.
/// </summary>
[Authorize(Roles = "Admin")]
public sealed class VerifyController(
	OrdersApiClient Orders,
	JwtTokenService Tokens,
	OutboundHeaderLog Headers,
	IOptions<AuthorizationOptions> AuthorizationOptions,
	IEnumerable<EndpointDataSource> EndpointSources) : Controller
{
	private const string Done    = "done";
	private const string NotDone = "notDone";
	private const string Unknown = "unknown";

	private static readonly TodoHeading[] Headings =
	[
		new("1", "Require an authenticated user in the Orders API"),
		new("2", "Require an authenticated user in the Web app"),
		new("3", "Keep static assets anonymous"),
		new("4", "Register JWT bearer authentication"),
		new("5", "Pass the token to the client"),
		new("6", "Send the token as a Bearer header"),
		new("7", "Add the authentication and authorization middleware")
	];

	public IActionResult Index() => View(Headings);

	/// <summary>Polled by the Verify page and by the chips on the Exercise page.</summary>
	[HttpGet]
	public async Task<IActionResult> Status(CancellationToken Cancel)
	{
		var OrdersLink = Url.Action("Index", "Orders")!;
		var JwtLink    = Url.Action("Index", "JwtBrowser")!;

		// Three probes of GET /orders: no token, alice's token (never registered anywhere), and the same
		// token with its signature damaged. They publish nothing and record nothing.
		var Alice    = Tokens.CreateToken(new DemoUser("alice", string.Empty, ["Admin"])).AccessToken;
		var Anonymous = await TryProbeAsync(null, Cancel);
		var Valid     = await TryProbeAsync(Alice, Cancel);
		var Forged    = await TryProbeAsync(Tamper(Alice), Cancel);

		var ApiFallback = ApiRequiresAuthentication(Anonymous, OrdersLink);
		var Bearer      = BearerRegistered(Anonymous, Valid, Forged, ApiFallback, OrdersLink);
		var Client      = SetTokenWorks(OrdersLink);

		return Json(new
		{
			Exercise = 3,
			Todos    = new[]
			{
				ApiFallback,
				WebFallback(OrdersLink),
				StaticAssetsAnonymous(OrdersLink),
				Bearer,
				TokenPassed(Client, OrdersLink),
				Client,
				Middleware(JwtLink)
			},
			At       = DateTimeOffset.UtcNow
		});
	}

	private async Task<ProbeResult?> TryProbeAsync(string? Token, CancellationToken Cancel)
	{
		try
		{
			return await Orders.ProbeAsync(Token, "/orders", Cancel);
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			return null;
		}
	}

	// Changes one character in the middle of the signature, where it cannot be base64 padding.
	private static string Tamper(string Token)
	{
		var Dot = Token.LastIndexOf('.');

		if (Dot < 0 || Token.Length - Dot < 12)
			return Token + "x";

		var At = Dot + 8;
		var Swap = Token[At] == 'A' ? 'B' : 'A';

		return string.Concat(Token.AsSpan(0, At), Swap.ToString(), Token.AsSpan(At + 1));
	}

	private static bool IsMissingAuthenticationScheme(ProbeResult? Probe) =>
		Probe is { Status: 500 } && Probe.Body?.Contains("IAuthenticationService", StringComparison.Ordinal) == true;

	// TODO 1 — the Orders API refuses an anonymous caller.
	private static TodoStatus ApiRequiresAuthentication(ProbeResult? Anonymous, string Link)
	{
		var Title = Headings[0].Title;

		if (Anonymous is null)
			return new("1", Title, Unknown, "The Orders API did not answer. Start it, then check back.", Link);

		if (Anonymous.Status == 200)
			return new("1", Title, NotDone,
				"An anonymous call to GET /orders returned the orders: nothing requires an authenticated user yet. Add the fallback policy.",
				Link);

		if (Anonymous.Status == 401)
			return new("1", Title, Done, "An anonymous call to GET /orders was refused with 401.", Link);

		if (IsMissingAuthenticationScheme(Anonymous))
			return new("1", Title, Done,
				"An anonymous call hit the fallback policy: the API fails with 500 until authentication is registered (TODO 4).",
				Link);

		return new("1", Title, Unknown, $"An anonymous call to GET /orders was answered {Anonymous.Status}.", Link);
	}

	// TODO 4 — tokens are validated: a valid one is accepted, a tampered one is not, and the challenge says Bearer.
	private static TodoStatus BearerRegistered(ProbeResult? Anonymous, ProbeResult? Valid, ProbeResult? Forged, TodoStatus ApiFallback, string Link)
	{
		var Title = Headings[3].Title;

		if (Anonymous is null)
			return new("4", Title, Unknown, "The Orders API did not answer. Start it, then check back.", Link);

		if (ApiFallback.State != Done)
			return new("4", Title, Unknown, "Nothing asks for a token yet: finish TODO 1 first.", Link);

		if (IsMissingAuthenticationScheme(Anonymous))
			return new("4", Title, NotDone,
				"The Orders API has a policy but no authentication scheme (\"Unable to find the required 'IAuthenticationService'\"). Register JWT bearer authentication.",
				Link);

		if (Anonymous.WwwAuthenticate?.Contains("Bearer", StringComparison.OrdinalIgnoreCase) != true)
			return new("4", Title, NotDone,
				"The anonymous 401 carries no WWW-Authenticate: Bearer challenge. Register the JwtBearer scheme as the default.",
				Link);

		if (Valid is { Status: 401 })
			return new("4", Title, NotDone,
				"A valid token from the Web app was refused with 401. Check ValidIssuer, ValidAudience and the signing key against the Web app's Jwt settings.",
				Link);

		if (Forged is { Status: 200 })
			return new("4", Title, NotDone,
				"A token with a damaged signature was accepted. Set ValidateIssuerSigningKey to true and give the handler the signing key.",
				Link);

		if (Valid is { Status: 200 } && Forged is { Status: 401 })
			return new("4", Title, Done,
				"No token gets 401 with a Bearer challenge, a valid token gets 200 and a tampered one gets 401.",
				Link);

		return new("4", Title, Unknown, $"The probes were answered {Valid?.Status.ToString() ?? "nothing"} and {Forged?.Status.ToString() ?? "nothing"}.", Link);
	}

	// TODO 2 — the Web app has its own fallback policy.
	private TodoStatus WebFallback(string Link)
	{
		var Title = Headings[1].Title;

		return AuthorizationOptions.Value.FallbackPolicy is not null
			? new("2", Title, Done, "The Web app's authorization options carry a fallback policy.", Link)
			: new("2", Title, NotDone,
				"The Web app has no fallback policy: an endpoint without [Authorize] is open to anonymous visitors. Add one in Program.cs.",
				Link);
	}

	// TODO 3 — the static asset endpoints are marked anonymous, so the policy does not hide the CSS.
	private TodoStatus StaticAssetsAnonymous(string Link)
	{
		var Title = Headings[2].Title;

		var Asset = EndpointSources
			.SelectMany(Source => Source.Endpoints)
			.OfType<RouteEndpoint>()
			.FirstOrDefault(Endpoint => Endpoint.RoutePattern.RawText?.Contains("site", StringComparison.OrdinalIgnoreCase) == true
				&& Endpoint.RoutePattern.RawText.EndsWith(".css", StringComparison.OrdinalIgnoreCase));

		if (Asset is null)
			return new("3", Title, Unknown, "The static asset endpoints could not be found: is MapStaticAssets called?", Link);

		return Asset.Metadata.GetMetadata<IAllowAnonymous>() is not null
			? new("3", Title, Done, "The static asset endpoints are marked AllowAnonymous.", Link)
			: new("3", Title, NotDone,
				"The static asset endpoints are not anonymous: with a fallback policy the browser cannot load the CSS before sign-in. Chain AllowAnonymous onto MapStaticAssets.",
				Link);
	}

	// TODO 6 — SetToken really puts a Bearer header on the client (checked on a throwaway client).
	private static TodoStatus SetTokenWorks(string Link)
	{
		var Title = Headings[5].Title;

		using var Http = new HttpClient();
		new OrdersApiClient(Http).SetToken("probe");

		return Http.DefaultRequestHeaders.Authorization is { Scheme: "Bearer" }
			? new("6", Title, Done, "OrdersApiClient.SetToken puts an Authorization: Bearer header on the client.", Link)
			: new("6", Title, NotDone,
				"OrdersApiClient.SetToken leaves the client without an Authorization header. Set DefaultRequestHeaders.Authorization to a Bearer value.",
				Link);
	}

	// TODO 5 — the controller hands the token to the client: the last Orders view carried a bearer header.
	private TodoStatus TokenPassed(TodoStatus Client, string Link)
	{
		var Title  = Headings[4].Title;
		var Latest = Headers.Latest;

		if (Latest is null)
			return new("5", Title, Unknown, "The Orders page has not been viewed in this run. Open Orders as alice, then check back.", Link);

		if (Latest.HasBearer)
			return new("5", Title, Done, $"The last Orders view ({Latest.Path}) sent an Authorization: Bearer header.", Link);

		if (Client.State != Done)
			return new("5", Title, Unknown, "The client cannot send a header yet: finish TODO 6 first.", Link);

		return new("5", Title, NotDone,
			$"The last Orders view ({Latest.Path}) sent no Authorization header although the client can. Call SetToken from AttachToken.",
			Link);
	}

	// TODO 7 — has no behaviour of its own.
	private static TodoStatus Middleware(string Link) =>
		new("7", Headings[6].Title, Unknown,
			"The pipeline behaves the same with or without the explicit UseAuthentication/UseAuthorization calls: ASP.NET Core inserts both when authentication and authorization are registered. Nothing observable proves this TODO; check the code.",
			Link);
}

/// <summary>One TODO's state. <c>State</c> is <c>done</c>, <c>notDone</c> or <c>unknown</c>.</summary>
public sealed record class TodoStatus(string Key, string Title, string State, string Detail, string Link);

/// <summary>A TODO as the Verify page lists it.</summary>
public sealed record class TodoHeading(string Key, string Title);
