using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Models.Auth;
using Web.Services;

namespace Web.Controllers;

public sealed class AccountController(DemoUserStore UserStore, PasskeyCredentialStore CredentialStore) : Controller
{
	[AllowAnonymous]
	[HttpGet]
	public IActionResult Login(string? ReturnUrl = null)
	{
		return View(new LoginViewModel { ReturnUrl = ReturnUrl });
	}

	[AllowAnonymous]
	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Login(LoginViewModel Model)
	{
		if (!ModelState.IsValid)
			return View(Model);

		DemoUser? Account = UserStore.ValidateCredentials(Model.Username, Model.Password);
		if (Account is null)
		{
			ModelState.AddModelError(string.Empty, "Invalid username or password.");
			return View(Model);
		}

		List<Claim> Claims =
		[
			new(ClaimTypes.NameIdentifier, Account.Username),
			new(ClaimTypes.Name, Account.Username),
			new("auth_method", "username_password")
		];
		Claims.AddRange(Account.Roles.Select(Role => new Claim(ClaimTypes.Role, Role)));

		ClaimsPrincipal Principal = new(
			new ClaimsIdentity(Claims, CookieAuthenticationDefaults.AuthenticationScheme));

		await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, Principal);

		return ContinueAfterSignIn(Account.Username, Model.ReturnUrl);
	}

	/// <summary>
	/// Landing point after an external (OIDC) sign-in. The cookie is already issued by the
	/// OIDC handler, so this only decides whether to offer passkey enrolment first.
	/// </summary>
	[Authorize]
	[HttpGet]
	public IActionResult PasskeyCheck(string? ReturnUrl = null)
	{
		return ContinueAfterSignIn(User.Identity!.Name!, ReturnUrl);
	}

	[Authorize]
	[HttpGet]
	public IActionResult Profile()
	{
		return View();
	}

	[Authorize]
	[HttpPost]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Logout()
	{
		await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
		return RedirectToAction("Index", "Home");
	}

	[AllowAnonymous]
	[HttpGet]
	public IActionResult OpenIdLogin(string? ReturnUrl = null)
	{
		AuthenticationProperties AuthProperties = new()
		{
			// Come back through PasskeyCheck so first-time SSO users are asked to enrol a passkey too.
			RedirectUri = Url.Action(nameof(PasskeyCheck), new { ReturnUrl })
		};

		return Challenge(AuthProperties, OpenIdConnectDefaults.AuthenticationScheme);
	}

	[AllowAnonymous]
	[HttpGet]
	public IActionResult AccessDenied()
	{
		return View();
	}

	/// <summary>
	/// Shared by every interactive sign-in: a user with no passkey yet is sent to the enrolment
	/// page (with the real destination as ReturnUrl); everyone else goes straight on.
	/// </summary>
	private IActionResult ContinueAfterSignIn(string Username, string? ReturnUrl)
	{
		string Destination = !string.IsNullOrWhiteSpace(ReturnUrl) && Url.IsLocalUrl(ReturnUrl)
			? ReturnUrl
			: Url.Action(nameof(Profile))!;

		if (!CredentialStore.HasCredentials(Username))
			return RedirectToAction("Register", "Passkey", new { ReturnUrl = Destination });

		return Redirect(Destination);
	}
}
