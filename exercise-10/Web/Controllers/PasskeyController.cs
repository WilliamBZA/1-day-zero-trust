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
	/// Validate the attestation response and store the new credential together with the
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

		RegisteredPublicKeyCredential Result = await Fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
		{
			AttestationResponse                = AttestationResponse,
			OriginalOptions                    = Options,
			IsCredentialIdUniqueToUserCallback = (Args, _) => Task.FromResult(!CredentialStore.CredentialExists(Args.CredentialId))
		}, HttpContext.RequestAborted);

		CredentialStore.Store(Username, Roles, Result.Id, Result.PublicKey, Result.SignCount);

		return Ok("Passkey registered successfully.");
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
	/// Validate the assertion response, update the counter, and sign the credential's owner
	/// in with a session cookie.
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

		VerifyAssertionResult Result = await Fido2.MakeAssertionAsync(new MakeAssertionParams
		{
			AssertionResponse      = AssertionResponse,
			OriginalOptions        = Options,
			StoredPublicKey        = Credential.PublicKey,
			StoredSignatureCounter = Credential.SignCount,
			// The user handle was set to the username at registration; it must match the credential's owner.
			IsUserHandleOwnerOfCredentialIdCallback = (Args, _) =>
				Task.FromResult(string.Equals(Credential.Username, Encoding.UTF8.GetString(Args.UserHandle), StringComparison.OrdinalIgnoreCase))
		}, HttpContext.RequestAborted);

		CredentialStore.UpdateCounter(AssertionResponse.Id, Result.SignCount);

		List<Claim> Claims =
		[
			new(ClaimTypes.NameIdentifier, Credential.Username),
			new(ClaimTypes.Name,           Credential.Username),
			new("auth_method",             "passkey")
		];
		Claims.AddRange(Credential.Roles.Select(Role => new Claim(ClaimTypes.Role, Role)));

		ClaimsPrincipal Principal = new(new ClaimsIdentity(Claims, CookieAuthenticationDefaults.AuthenticationScheme));
		await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, Principal);

		return Ok(new { RedirectUrl = SafeReturnUrl(ReturnUrl) ?? Url.Action("Profile", "Account") });
	}

	private string? SafeReturnUrl(string? ReturnUrl)
		=> !string.IsNullOrWhiteSpace(ReturnUrl) && Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null;
}
