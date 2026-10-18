using System.Security.Claims;
using System.Text;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Models.Passkey;
using Web.Services;

namespace Web.Controllers;

/// <summary>
/// WebAuthn (passkey) ceremonies.
/// Registration requires a signed-in session (password or SSO) and binds the new credential to
/// that identity. Login is anonymous and ends in the same cookie session that
/// <see cref="AccountController"/> issues after a password login.
/// </summary>
public sealed class PasskeyController(
	Fido2                  Fido2,
	PasskeyCredentialStore CredentialStore) : Controller
{
	private const string RegistrationOptionsKey = "passkey.reg.options";
	private const string AssertionOptionsKey    = "passkey.auth.options";

	// ── Registration ───────────────────────────────────────────────────────

	/// <summary>
	/// Shown straight after a first password or SSO login when the user has no passkey yet,
	/// and reachable from the navigation at any time to add another one.
	/// </summary>
	[Authorize]
	[HttpGet]
	public IActionResult Register(string? ReturnUrl = null)
	{
		string Username = User.Identity!.Name!;

		return View(new PasskeyRegisterViewModel
		{
			Username        = Username,
			ReturnUrl       = SafeReturnUrl(ReturnUrl),
			RegisteredCount = CredentialStore.GetForUser(Username).Count
		});
	}

	/// <summary>
	/// Issue a registration challenge for the signed-in user. The username comes from the
	/// session cookie, never from the request, so a passkey can only be added to your own account.
	/// </summary>
	[Authorize]
	[HttpPost]
	public IActionResult RegisterBegin()
	{
		string Username = User.Identity!.Name!;

		Fido2User FidoUser = new()
		{
			Id          = Encoding.UTF8.GetBytes(Username),
			Name        = Username,
			DisplayName = Username
		};

		CredentialCreateOptions Options = Fido2.RequestNewCredential(new RequestNewCredentialParams
		{
			User               = FidoUser,
			ExcludeCredentials = [.. CredentialStore.GetForUser(Username).Select(Credential => new PublicKeyCredentialDescriptor(Credential.CredentialId))],
			AuthenticatorSelection = new AuthenticatorSelection
			{
				ResidentKey      = ResidentKeyRequirement.Required,
				UserVerification = UserVerificationRequirement.Preferred
			}
		});

		HttpContext.Session.SetString(RegistrationOptionsKey, Options.ToJson());

		return Ok(Options);
	}

	/// <summary>
	/// TODO 1: Validate the attestation response and store the new credential together with the
	/// identity (username + roles) of the current session.
	/// </summary>
	[Authorize]
	[HttpPost]
	public async Task<IActionResult> RegisterComplete([FromBody] AuthenticatorAttestationRawResponse AttestationResponse)
	{
		string                Username = User.Identity!.Name!;
		IReadOnlyList<string> Roles    = [.. User.FindAll(ClaimTypes.Role).Select(Claim => Claim.Value)];

		string? StoredOptions = HttpContext.Session.GetString(RegistrationOptionsKey);
		if (StoredOptions is null)
			return BadRequest("No passkey registration in progress.");

		CredentialCreateOptions Options = CredentialCreateOptions.FromJson(StoredOptions);

		// ── Exercise 2, TODO 1 ────────────────────────────────────────────────
		// GOAL: Validate the WebAuthn attestation and persist the new credential,
		// bound to the signed-in identity, so the user can log in with their passkey
		// from now on — whether they originally signed in with a password or via SSO.
		//
		// HINT 1 — Call await Fido2.MakeNewCredentialAsync(...) passing a
		//           MakeNewCredentialParams with AttestationResponse, OriginalOptions
		//           (= Options), and an IsCredentialIdUniqueToUserCallback that returns
		//           Task.FromResult(!CredentialStore.CredentialExists(Args.CredentialId)).
		//           Pass HttpContext.RequestAborted as the cancellation token.
		// HINT 2 — Call CredentialStore.Store() with Username, Roles, Result.Id,
		//           Result.PublicKey and Result.SignCount.
		// HINT 3 — Return Ok("Passkey registered successfully.").
		// HINT 4 — See solutions/exercise-2/ for the full implementation.
		// ─────────────────────────────────────────────────────────────────────

		// YOUR CODE STARTS HERE ↓

		// YOUR CODE ENDS HERE ↑
		throw new NotImplementedException("TODO 1: complete passkey registration");
	}

	// ── Authentication ─────────────────────────────────────────────────────

	/// <summary>
	/// Start a usernameless (discoverable-credential) login. The browser lets the user pick
	/// any passkey registered for this origin, so nothing identifying is sent up front.
	/// </summary>
	[AllowAnonymous]
	[HttpPost]
	public IActionResult LoginBegin()
	{
		AssertionOptions Options = Fido2.GetAssertionOptions(new GetAssertionOptionsParams
		{
			AllowedCredentials = [],
			UserVerification   = UserVerificationRequirement.Preferred
		});

		HttpContext.Session.SetString(AssertionOptionsKey, Options.ToJson());

		return Ok(Options);
	}

	/// <summary>
	/// TODO 2 + TODO 3: Validate the assertion response, update the counter, and sign the
	/// credential's owner in with a session cookie.
	/// </summary>
	[AllowAnonymous]
	[HttpPost]
	public async Task<IActionResult> LoginComplete(
		[FromBody]  AuthenticatorAssertionRawResponse AssertionResponse,
		[FromQuery] string?                           ReturnUrl = null)
	{
		string? StoredOptions = HttpContext.Session.GetString(AssertionOptionsKey);
		if (StoredOptions is null)
			return BadRequest("No passkey login in progress.");

		AssertionOptions Options = AssertionOptions.FromJson(StoredOptions);

		// AssertionResponse.Id is the base64url-encoded credential ID.
		PasskeyCredential? Credential = CredentialStore.GetByCredentialId(AssertionResponse.Id);
		if (Credential is null)
			return Unauthorized("Unknown passkey. Sign in with your password or SSO and register it first.");

		// ── Exercise 2, TODO 2 ────────────────────────────────────────────────
		// GOAL: Validate the WebAuthn assertion to verify the user's passkey
		// and update the stored signature counter.
		//
		// HINT 1 — Call await Fido2.MakeAssertionAsync(...) with a MakeAssertionParams
		//           containing AssertionResponse, OriginalOptions (= Options),
		//           StoredPublicKey (= Credential.PublicKey),
		//           StoredSignatureCounter (= Credential.SignCount), and an
		//           IsUserHandleOwnerOfCredentialIdCallback that compares
		//           Credential.Username against Encoding.UTF8.GetString(Args.UserHandle)
		//           (the handle was set to the username at registration).
		//           Pass HttpContext.RequestAborted as the cancellation token.
		// HINT 2 — After validation, call CredentialStore.UpdateCounter() with
		//           AssertionResponse.Id and Result.SignCount.
		// HINT 3 — See solutions/exercise-2/ for the full implementation.
		// ─────────────────────────────────────────────────────────────────────

		// YOUR CODE STARTS HERE ↓

		// YOUR CODE ENDS HERE ↑

		// ── Exercise 2, TODO 3 ────────────────────────────────────────────────
		// GOAL: Sign the credential's owner in with a session cookie, the same way
		// AccountController does after a password login. The identity comes from the
		// credential record (Credential.Username / Credential.Roles), captured at enrolment.
		//
		// HINT 1 — Build a List<Claim> with NameIdentifier, Name, and a custom
		//           "auth_method" claim set to "passkey".
		//           Add one ClaimTypes.Role per entry in Credential.Roles.
		// HINT 2 — Wrap in new ClaimsIdentity(Claims, CookieAuthenticationDefaults.AuthenticationScheme)
		//           then new ClaimsPrincipal(identity).
		// HINT 3 — Call await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal).
		// HINT 4 — Return Ok(new { RedirectUrl = SafeReturnUrl(ReturnUrl) ?? Url.Action("Profile", "Account") }).
		//           The sign-in page follows RedirectUrl once the cookie is set.
		// HINT 5 — See solutions/exercise-2/ for the full implementation.
		// ─────────────────────────────────────────────────────────────────────

		// YOUR CODE STARTS HERE ↓

		// YOUR CODE ENDS HERE ↑
		throw new NotImplementedException("TODO 2 + 3: complete passkey login");
	}

	private string? SafeReturnUrl(string? ReturnUrl)
		=> !string.IsNullOrWhiteSpace(ReturnUrl) && Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null;
}
