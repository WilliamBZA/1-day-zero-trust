using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Web.Controllers;

/// <summary>
/// Serves the instructions for this exercise. Anonymous, so the page stays reachable
/// after a default-deny FallbackPolicy is added.
/// </summary>
[AllowAnonymous]
public sealed class ExerciseController : Controller
{
	public IActionResult Index() => View();
}
