using System.Text.RegularExpressions;

namespace Web.Services;

/// <summary>What the Orders page says when the Orders API refused or failed the call, and where to look.</summary>
public sealed record class OrdersFailure(
	string Headline,
	string Explanation,
	string LinkController,
	string LinkAction,
	string LinkText,
	string? LinkFragment = null,
	string? PostAction = null,
	string? PostText = null);

/// <summary>
/// The Orders API's answer to <c>GET /orders</c>. A failure keeps the status and the body, so
/// the Orders page can name the exception the developer exception page reports.
/// </summary>
public sealed record class OrdersResult(int Status, Web.Models.Order[]? Orders, string? Body)
{
	public bool IsSuccess => Orders is not null;

	/// <summary>The exception type name found in a 5xx body, without its namespace.</summary>
	public string? ExceptionType => ExceptionTypeIn(Body);

	private static readonly Regex TypeName = new(@"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)*([A-Za-z_][A-Za-z0-9_]*Exception)\b", RegexOptions.Compiled);

	public static string? ExceptionTypeIn(string? Body)
	{
		if (string.IsNullOrEmpty(Body))
			return null;

		var Match = TypeName.Match(Body);

		return Match.Success ? Match.Groups[1].Value : null;
	}
}
