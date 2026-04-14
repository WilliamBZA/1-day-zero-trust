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

        List<Claim> claims =
        [
            new(ClaimTypes.NameIdentifier, User.Username),
            new(ClaimTypes.Name,           User.Username),
            new("auth_method",             "username_password"),
        ];
        claims.AddRange(User.Roles.Select(r => new Claim(ClaimTypes.Role, r)));

        var identity  = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);
        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);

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
