using System.ComponentModel.DataAnnotations;

namespace Web.Models.Auth;

public sealed class TokenRequest
{
    [Required]
    public string Username { get; set; } = string.Empty;

    [Required]
    public string Password { get; set; } = string.Empty;
}
