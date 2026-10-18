namespace Web.Services;

/// <summary>
/// Typed client for the Reports Service. <c>GET /reports</c> is anonymous, so no token is
/// attached. The capstone only reads the entries: the Message encryption card shows which
/// key the last message was decrypted with.
/// </summary>
public sealed class ReportsApiClient(HttpClient Http)
{
	public async Task<ReportEntryDto[]> GetEntriesAsync(CancellationToken Cancel = default) =>
		await Http.GetFromJsonAsync<ReportEntryDto[]>("/reports", Cancel) ?? [];
}

/// <summary>A message the Reports Service accepted (one entry of <c>GET /reports</c>).</summary>
public sealed record class ReportEntryDto
{
	public required string QueriedBy { get; init; }
	public required int OrderCount { get; init; }

	/// <summary>The encryption key the message was decrypted with.</summary>
	public string? KeyId { get; init; }

	/// <summary>When the Reports Service finished processing the message.</summary>
	public DateTimeOffset? ProcessedAt { get; init; }
}
