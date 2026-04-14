using System.Text;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Mvc;
using Web.Models.Passkey;
using Web.Services;

namespace Web.Controllers;

public sealed class PasskeyController : Controller
{
	private readonly Fido2                  _fido2;
	private readonly PasskeyCredentialStore _credentialStore;
	private readonly DemoUserStore          _userStore;

	public PasskeyController(
		Fido2                  fido2,
		PasskeyCredentialStore credentialStore,
		DemoUserStore          userStore)
	{
		_fido2           = fido2;
		_credentialStore = credentialStore;
		_userStore       = userStore;
	}

	// ── Views ──────────────────────────────────────────────────────────────

	[HttpGet]
	public IActionResult Register() => View();

	[HttpGet]
	public IActionResult Login() => View();

	// ── Registration ───────────────────────────────────────────────────────

	[HttpPost]
	public IActionResult RegisterBegin([FromBody] PasskeyRegisterBeginRequest request)
	{
		byte[] userHandle = Encoding.UTF8.GetBytes(request.Username);

		var user = new Fido2User
		{
			Id          = userHandle,
			Name        = request.Username,
			DisplayName = request.Username
		};

		var options = _fido2.RequestNewCredential(new RequestNewCredentialParams
		{
			User               = user,
			ExcludeCredentials = [],
			AuthenticatorSelection = new AuthenticatorSelection
			{
				ResidentKey      = ResidentKeyRequirement.Required,
				UserVerification = UserVerificationRequirement.Preferred
			}
		});

		HttpContext.Session.SetString("passkey.reg.options", options.ToJson());

		return Ok(options);
	}

	/// <summary>
	/// TODO 1: Validate the attestation response and store the new credential.
	/// </summary>
	[HttpPost]
	public async Task<IActionResult> RegisterComplete(
		[FromBody] AuthenticatorAttestationRawResponse attestationResponse)
	{
		var options = CredentialCreateOptions.FromJson(
			HttpContext.Session.GetString("passkey.reg.options")!);

		// ── Exercise 2, TODO 1 ────────────────────────────────────────────────
		// GOAL: Validate the WebAuthn attestation and persist the new credential
		// so the user can log in with their passkey in future.
		//
		// HINT 1 — Call _fido2.MakeNewCredentialAsync() passing a
		//           MakeNewCredentialParams with AttestationResponse, OriginalOptions,
		//           and an IsCredentialIdUniqueToUserCallback that checks
		//           _credentialStore.CredentialExists.
		// HINT 2 — Call _credentialStore.Store() with the username, result.Id,
		//           result.PublicKey, and result.SignCount. Return Ok().
		// HINT 3 — See solutions/exercise-2/ for the full implementation.
		// ─────────────────────────────────────────────────────────────────────

		// YOUR CODE STARTS HERE ↓

		// YOUR CODE ENDS HERE ↑
		throw new NotImplementedException("TODO 1: complete passkey registration");
	}

	// ── Authentication ─────────────────────────────────────────────────────

	[HttpPost]
	public IActionResult LoginBegin([FromBody] PasskeyLoginBeginRequest request)
	{
		var options = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
		{
			AllowedCredentials = [],
			UserVerification   = UserVerificationRequirement.Preferred
		});

		HttpContext.Session.SetString("passkey.auth.options", options.ToJson());

		return Ok(options);
	}

	/// <summary>
	/// TODO 2 + TODO 3: Validate the assertion response, update the counter, look up the
	/// user, and sign them in with a session cookie.
	/// </summary>
	[HttpPost]
	public async Task<IActionResult> LoginComplete(
		[FromBody] AuthenticatorAssertionRawResponse assertionResponse)
	{
		var options = AssertionOptions.FromJson(
			HttpContext.Session.GetString("passkey.auth.options")!);

		// assertionResponse.Id is the base64url-encoded credential ID (string).
		// Use it to look up the stored credential:
		var cred = _credentialStore.GetByCredentialId(assertionResponse.Id)
				   ?? throw new Exception("Credential not found");

		// ── Exercise 2, TODO 2 ────────────────────────────────────────────────
		// GOAL: Validate the WebAuthn assertion to verify the user's passkey
		// and update the stored signature counter.
		//
		// HINT 1 — Call _fido2.MakeAssertionAsync() with a MakeAssertionParams
		//           containing AssertionResponse, OriginalOptions, StoredPublicKey,
		//           StoredSignatureCounter, and an IsUserHandleOwnerOfCredentialIdCallback
		//           that compares cred.Username against _userStore.GetByHandle().
		// HINT 2 — After validation, call _credentialStore.UpdateCounter() with
		//           assertionResponse.Id and result.SignCount.
		// ─────────────────────────────────────────────────────────────────────

		// YOUR CODE STARTS HERE ↓

		// YOUR CODE ENDS HERE ↑

		// ── Exercise 2, TODO 3 ────────────────────────────────────────────────
		// GOAL: Resolve the authenticated user and sign them in with a session
		// cookie, the same way AccountController does after password login.
		//
		// HINT 1 — Look up the user with _userStore.GetByHandle() passing
		//           assertionResponse.Response.UserHandle (a byte[]).
		// HINT 2 — Build a List<Claim> with NameIdentifier, Name, and a custom
		//           "auth_method" claim set to "passkey".
		//           Add one ClaimTypes.Role per entry in user.Roles.
		// HINT 3 — Wrap in new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme)
		//           then new ClaimsPrincipal(identity).
		// HINT 4 — Call await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal).
		// HINT 5 — Return Ok(new { redirectUrl = "/" }).
		// HINT 6 — See solutions/exercise-2/ for the full implementation.
		// ─────────────────────────────────────────────────────────────────────

		// YOUR CODE STARTS HERE ↓

		// YOUR CODE ENDS HERE ↑
		throw new NotImplementedException("TODO 2 + 3: complete passkey login");
	}
}
