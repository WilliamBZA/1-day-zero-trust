namespace Web.Services;

/// <summary>
/// Typed client for the Reports Service. Its endpoints are anonymous, like
/// <c>GET /reports</c>, so no token is attached.
/// </summary>
public sealed class ReportsApiClient(HttpClient Http)
{
	public async Task<ReportEntryDto[]> GetEntriesAsync(CancellationToken Cancel = default) =>
		await Http.GetFromJsonAsync<ReportEntryDto[]>("/reports", Cancel) ?? [];

	public Task<ReportsStatusDto?> GetStatusAsync(CancellationToken Cancel = default) =>
		Http.GetFromJsonAsync<ReportsStatusDto>("/reports/status", Cancel);

	public async Task<ReportsStatusDto?> SetProcessingAsync(bool Paused, CancellationToken Cancel = default)
	{
		using var Response = await Http.PostAsJsonAsync("/reports/processing", new { Paused }, Cancel);
		Response.EnsureSuccessStatusCode();

		return await Response.Content.ReadFromJsonAsync<ReportsStatusDto>(Cancel);
	}

	public async Task<DeadLetterDto[]> GetDeadLettersAsync(CancellationToken Cancel = default) =>
		await Http.GetFromJsonAsync<DeadLetterDto[]>("/reports/dead-letters", Cancel) ?? [];
}

/// <summary>A message the Reports Service accepted (one entry of <c>GET /reports</c>).</summary>
public sealed record class ReportEntryDto
{
	public required string QueriedBy { get; init; }
	public required int OrderCount { get; init; }
	public required string MessageId { get; init; }
	public string? Subject { get; init; }
	public required DateTimeOffset EnqueuedTime { get; init; }
	public required DateTimeOffset ProcessedAt { get; init; }
	public DateTime? TokenValidFrom { get; init; }
	public required DateTime TokenValidTo { get; init; }
	public required int DeliveryCount { get; init; }
}

public sealed record class ReportsStatusDto
{
	public required bool ValidateLifetime { get; init; }
	public required bool Paused { get; init; }
	public required string QueueName { get; init; }
}

/// <summary>A message in the dead-letter sub-queue, as the attendee's code dead-lettered it.</summary>
public sealed record class DeadLetterDto
{
	public required string MessageId { get; init; }
	public string? Subject { get; init; }
	public string? Reason { get; init; }
	public string? Description { get; init; }
	public required DateTimeOffset EnqueuedTime { get; init; }
	public required long SequenceNumber { get; init; }
}
