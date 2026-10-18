namespace ReportsService.Data;

/// <summary>
/// The newest exceptions the Service Bus processor raised while handling messages.
/// A message that keeps failing is redelivered until the broker dead-letters it as
/// <c>MaxDeliveryCountExceeded</c>; this is where the reason for that failure is kept.
/// </summary>
public sealed class ProcessingErrorStore
{
	private const int Capacity = 20;

	private readonly Lock _gate = new();
	private readonly List<ProcessingError> _errors = [];

	/// <summary>Newest first.</summary>
	public IReadOnlyList<ProcessingError> All
	{
		get
		{
			lock (_gate)
			{
				return [.. _errors];
			}
		}
	}

	public void Add(Exception Error)
	{
		var Message = Error.Message.Length > 300 ? Error.Message[..300] : Error.Message;

		lock (_gate)
		{
			_errors.Insert(0, new ProcessingError(DateTimeOffset.UtcNow, Error.GetType().Name, Message));

			if (_errors.Count > Capacity)
				_errors.RemoveRange(Capacity, _errors.Count - Capacity);
		}
	}
}

public sealed record class ProcessingError(DateTimeOffset At, string Type, string Message);
