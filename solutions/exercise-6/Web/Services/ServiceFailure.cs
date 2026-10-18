namespace Web.Services;

/// <summary>
/// Tells "the service did not answer" apart from a bug. The resilience handler turns
/// repeated failures into its own exception types (circuit open, timeout) that are not
/// <see cref="HttpRequestException"/>s, so those count as unreachable too.
/// </summary>
public static class ServiceFailure
{
	public static bool IsUnreachable(Exception Error) =>
		Error is HttpRequestException or OperationCanceledException
		|| Error.GetType().Namespace?.StartsWith("Polly", StringComparison.Ordinal) == true;
}
