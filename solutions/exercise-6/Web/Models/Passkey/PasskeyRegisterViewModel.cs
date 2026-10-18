namespace Web.Models.Passkey;

public sealed record class PasskeyRegisterViewModel
{
	public required string  Username        { get; init; }
	public required int     RegisteredCount { get; init; }
	public          string? ReturnUrl       { get; init; }
}
