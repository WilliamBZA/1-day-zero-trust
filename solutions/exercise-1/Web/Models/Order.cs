namespace Web.Models;

public sealed record Order(int Id, string Description, string Owner, decimal Amount);
