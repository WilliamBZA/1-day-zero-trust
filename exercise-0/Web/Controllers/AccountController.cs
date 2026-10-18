using Web.Models.Auth;
using Web.Services;

namespace Web.Controllers;

public sealed class AccountController(DemoUserStore UserStore) : Controller
{
    [HttpGet]
    public IActionResult Login(string? ReturnUrl = null) =>
        View(new LoginViewModel { ReturnUrl = ReturnUrl });

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(LoginViewModel Model)
    {
        if (!ModelState.IsValid)
            return View(Model);

        // ── PIP ────────────────────────────────────────────────────────────
        // Collect identity attributes from the user store (the PIP).
        // The role claims we build here are the data the PDP (AdminHandler)
        // will read on every subsequent request to decide whether access
        // should be granted.
        // ───────────────────────────────────────────────────────────────────
        DemoUser? User = UserStore.ValidateCredentials(Model.Username, Model.Password);
        if (User is null)
        {
            ModelState.AddModelError(string.Empty, "Invalid username or password.");
            return View(Model);
        }

        List<Claim> Claims =
        [
            new(ClaimTypes.NameIdentifier, User.Username),
            new(ClaimTypes.Name, User.Username),
            ..User.Roles.Select(Role => new Claim(ClaimTypes.Role, Role))
        ];

        ClaimsIdentity Identity = new(Claims, CookieAuthenticationDefaults.AuthenticationScheme);
        ClaimsPrincipal Principal = new(Identity);

        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, Principal);

        if (!string.IsNullOrWhiteSpace(Model.ReturnUrl) && Url.IsLocalUrl(Model.ReturnUrl))
            return Redirect(Model.ReturnUrl);

        return RedirectToAction("Index", "Home");
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return RedirectToAction("Index", "Home");
    }

    [HttpGet]
    public IActionResult AccessDenied() => View();
}
