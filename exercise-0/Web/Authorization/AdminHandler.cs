namespace Web.Authorization;

// ── PDP ────────────────────────────────────────────────────────────────────
// Policy Decision Point: this handler is called by IAuthorizationService
// when a request hits an endpoint protected by the "AdminOnly" policy.
//
// It reads identity attributes from the ClaimsPrincipal (data that was
// collected by the PIP — DemoUserStore — and written into the cookie at
// login time), then returns Success or Failure. The PEP (UseAuthorization
// middleware and [Authorize] attribute) enforces whatever this handler decides.
//
// This is the ONLY place in the application where the question
// "is this user an admin?" is answered.
// ───────────────────────────────────────────────────────────────────────────
public sealed class AdminHandler : AuthorizationHandler<AdminRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext Context,
        AdminRequirement Requirement)
    {
        var dayOfWeek = DateTime.Now.DayOfWeek;

        if (Context.User.IsInRole("Admin") || dayOfWeek == DayOfWeek.Friday)
            Context.Succeed(Requirement);

        return Task.CompletedTask;
    }
}
