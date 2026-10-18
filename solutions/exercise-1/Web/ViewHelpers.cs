namespace Web;

/// <summary>
/// Presentation-only helpers shared by the OrderFlow views.
/// </summary>
public static class ViewHelpers
{
	/// <summary>
	/// Up to two initials for an avatar bubble.
	/// </summary>
	public static string Initials(string? Name)
	{
		if (string.IsNullOrWhiteSpace(Name))
		{
			return "?";
		}

		var Parts = Name.Split([' ', '.', '_', '-', '@'], StringSplitOptions.RemoveEmptyEntries);

		return Parts switch
		{
			[var First, .., var Last] => $"{char.ToUpperInvariant(First[0])}{char.ToUpperInvariant(Last[0])}",
			[var Single] => Single.Length >= 2 ? Single[..2].ToUpperInvariant() : Single.ToUpperInvariant(),
			_ => "?"
		};
	}

	/// <summary>
	/// Stable palette slot (1-6) so a given name always gets the same avatar colour.
	/// </summary>
	public static int AvatarHue(string? Name)
	{
		if (string.IsNullOrWhiteSpace(Name))
		{
			return 1;
		}

		var Sum = 0;

		foreach (var Character in Name)
		{
			Sum += Character;
		}

		return (Sum % 6) + 1;
	}

	/// <summary>
	/// Presentational demo status. The Order model deliberately has no status field -
	/// this derives one from the id so the table reads like a real order list without
	/// changing the model or the API contract.
	/// </summary>
	public static string OrderStatus(int Id) => (Id % 4) switch
	{
		0 => "Cancelled",
		1 => "Paid",
		2 => "Shipped",
		_ => "Pending"
	};
}
