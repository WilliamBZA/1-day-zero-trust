namespace Web.Models.Configuration;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    public string Issuer { get; set; } = "Web";

    public string Audience { get; set; } = "OrdersAPI";

    public string SigningKey { get; set; } = "ReplaceThisWithASecureKeyAtLeast32Chars";

    public int ExpirationMinutes { get; set; } = 30;
}
