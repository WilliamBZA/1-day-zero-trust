using Web.Authorization;
using Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews().AddRazorRuntimeCompilation();

// ── PIP ────────────────────────────────────────────────────────────────────
// Policy Information Point: DemoUserStore is the authoritative source of
// user attributes (username, roles). At login time, AccountController reads
// from here to build the ClaimsPrincipal that carries those attributes into
// every subsequent request, where the PDP reads them to make decisions.
builder.Services.AddSingleton<DemoUserStore>();
// ───────────────────────────────────────────────────────────────────────────

// ── PAP ────────────────────────────────────────────────────────────────────
// Policy Administration Point: policies are defined here. "AdminOnly" says
// a caller must satisfy AdminRequirement. The actual decision logic lives in
// AdminHandler (the PDP) — this is just the rule definition.
builder.Services.AddAuthorization(Options =>
{
    Options.AddPolicy("AdminOnly", Policy =>
        Policy.AddRequirements(new AdminRequirement()));

    Options.AddPolicy("ManagerOnDuty", Policy =>
    {
        Policy.RequireRole("Manager");
        Policy.RequireAssertion(context =>
        {   // PIP
            var now = DateTime.UtcNow.TimeOfDay;
            var start = new TimeSpan(8, 0, 0);  // 8:00 AM
            var end = new TimeSpan(18, 0, 0);   // 6:00 PM
            return now >= start && now <= end;
        });
    });
});
builder.Services.AddSingleton<IAuthorizationHandler, AdminHandler>();
// ───────────────────────────────────────────────────────────────────────────

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(Options =>
    {
        Options.LoginPath = "/Account/Login";
        Options.LogoutPath = "/Account/Logout";
        Options.AccessDeniedPath = "/Account/AccessDenied";
    });

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();
app.UseAuthentication();

// ── PEP ────────────────────────────────────────────────────────────────────
// Policy Enforcement Point: this middleware intercepts every request that
// targets a protected endpoint. It asks the PDP (IAuthorizationService /
// AdminHandler) for a decision, then either lets the request through or
// returns 401 Unauthorized / 403 Forbidden. The handler never runs if the
// PDP says no.
app.UseAuthorization();
// ───────────────────────────────────────────────────────────────────────────

app.MapStaticAssets();
app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();
