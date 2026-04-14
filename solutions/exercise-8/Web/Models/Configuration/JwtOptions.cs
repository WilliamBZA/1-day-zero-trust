namespace Web.Models.Configuration;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    public string Issuer { get; set; } = "Web";

    public string Audience { get; set; } = "OrdersAPI";

    public string SigningKey { get; set; } = "ReplaceThisWithASecureKeyAtLeast32Chars";

    public int ExpirationMinutes { get; set; } = 30;

    public JwtKeyOptions[] Keys { get; set; } = [];
}

public sealed class JwtKeyOptions
{
    public string Id { get; set; } = "";
    public string Value { get; set; } = "";
    public bool IsActive { get; set; }
}
