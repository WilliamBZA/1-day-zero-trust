using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Models.Auth;
using Web.Services;

namespace Web.Controllers;

public sealed class AccountController : Controller
{
    private readonly DemoUserStore UserStore;

    public AccountController(DemoUserStore UserStore)
    {
        this.UserStore = UserStore;
    }

    [HttpGet]
    public IActionResult Login(string? ReturnUrl = null)
    {
        return View(new LoginViewModel { ReturnUrl = ReturnUrl });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(LoginViewModel Model)
    {
        if (!ModelState.IsValid)
            return View(Model);

        DemoUser? User = UserStore.ValidateCredentials(Model.Username, Model.Password);
        if (User is null)
        {
            ModelState.AddModelError(string.Empty, "Invalid username or password.");
            return View(Model);
        }

        // ── Exercise 1, TODO 2 ──────────────────────────────────────────────
        // GOAL: Build a ClaimsPrincipal from the validated user and write the
        // encrypted session cookie that identifies future requests.
        //
        // HINT 1 — Build a List<Claim> containing NameIdentifier, Name,
        //           auth_method ("username_password"), and one ClaimTypes.Role
        //           claim per entry in User.Roles.
        // HINT 2 — Wrap the claims in a ClaimsIdentity (pass the cookie scheme
        //           name as the authenticationType), then a ClaimsPrincipal,
        //           then call await HttpContext.SignInAsync() with that principal.
        // HINT 3 — See solutions/exercise-1/ for the full implementation.
        //
        // YOUR CODE STARTS HERE ↓

        // YOUR CODE ENDS HERE ↑
        // ─────────────────────────────────────────────────────────────────────

        if (!string.IsNullOrWhiteSpace(Model.ReturnUrl) && Url.IsLocalUrl(Model.ReturnUrl))
            return Redirect(Model.ReturnUrl);

        return RedirectToAction(nameof(Profile));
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

    [HttpGet]
    public IActionResult OpenIdLogin(string? ReturnUrl = null)
    {
        string? Redirect = string.IsNullOrWhiteSpace(ReturnUrl) ? Url.Action(nameof(Profile)) : ReturnUrl;

        AuthenticationProperties AuthProperties = new()
        {
            RedirectUri = Redirect
        };

        return Challenge(AuthProperties, OpenIdConnectDefaults.AuthenticationScheme);
    }

    [HttpGet]
    public IActionResult AccessDenied()
    {
        return View();
    }
}
