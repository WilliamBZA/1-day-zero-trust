using System.Security.Claims;
using System.Text;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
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
	/// Validate the attestation response and store the new credential.
	/// </summary>
	[HttpPost]
	public async Task<IActionResult> RegisterComplete(
		[FromBody] AuthenticatorAttestationRawResponse attestationResponse)
	{
		var options = CredentialCreateOptions.FromJson(
			HttpContext.Session.GetString("passkey.reg.options")!);

		var result = await _fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
		{
			AttestationResponse               = attestationResponse,
			OriginalOptions                   = options,
			IsCredentialIdUniqueToUserCallback = async (args, ct) =>
				!_credentialStore.CredentialExists(args.CredentialId)
		}, HttpContext.RequestAborted);

		_credentialStore.Store(options.User.Name!, result.Id,
							   result.PublicKey, result.SignCount);

		return Ok("Passkey registered successfully.");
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
	/// Validate the assertion response, update the counter, look up the
	/// user, and sign them in with a session cookie.
	/// </summary>
	[HttpPost]
	public async Task<IActionResult> LoginComplete(
		[FromBody] AuthenticatorAssertionRawResponse assertionResponse)
	{
		var options = AssertionOptions.FromJson(
			HttpContext.Session.GetString("passkey.auth.options")!);

		var cred = _credentialStore.GetByCredentialId(assertionResponse.Id)
				   ?? throw new Exception("Credential not found");

		var result = await _fido2.MakeAssertionAsync(new MakeAssertionParams
		{
			AssertionResponse          = assertionResponse,
			OriginalOptions            = options,
			StoredPublicKey            = cred.PublicKey,
			StoredSignatureCounter     = cred.SignCount,
			IsUserHandleOwnerOfCredentialIdCallback = async (args, ct) =>
				cred.Username == _userStore.GetByHandle(args.UserHandle)?.Username
		}, HttpContext.RequestAborted);

		_credentialStore.UpdateCounter(assertionResponse.Id, result.SignCount);

		var user = _userStore.GetByHandle(assertionResponse.Response.UserHandle!)!;

		var claims = new List<Claim>
		{
			new(ClaimTypes.NameIdentifier, user.Username),
			new(ClaimTypes.Name,           user.Username),
			new("auth_method",             "passkey")
		};
		claims.AddRange(user.Roles.Select(r => new Claim(ClaimTypes.Role, r)));

		var identity  = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
		var principal = new ClaimsPrincipal(identity);
		await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);

		return Ok(new { redirectUrl = "/" });
	}
}
