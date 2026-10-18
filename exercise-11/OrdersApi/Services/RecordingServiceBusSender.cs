using Azure.Messaging.ServiceBus;

namespace OrdersApi.Services;

/// <summary>
/// Stands in for the registered <see cref="ServiceBusSender"/> and records every message
/// sent through it before handing it on, for the Audit log. Callers inject
/// <see cref="ServiceBusSender"/> and call it exactly as before; no code under test
/// knows this class exists. One thing changes: a message that carries no id is given a
/// GUID, because the Reports Service's verdict can only be matched to an event by id. A
/// message that already has one (exercise 9's TODO 2 sets it from the service token)
/// is left alone, so a forgotten id shows up as an id that differs from the token's.
/// </summary>
public sealed class RecordingServiceBusSender(
	ServiceBusSender Inner,
	PublishedEventStore Events,
	IHttpContextAccessor Accessor) : ServiceBusSender
{
	public override string EntityPath => Inner.EntityPath;

	public override string FullyQualifiedNamespace => Inner.FullyQualifiedNamespace;

	public override string Identifier => Inner.Identifier;

	public override bool IsClosed => Inner.IsClosed;

	public override async Task SendMessageAsync(ServiceBusMessage Message, CancellationToken Cancel = default)
	{
		var Entry = Record(Message);

		try
		{
			await Inner.SendMessageAsync(Message, Cancel);
		}
		catch
		{
			Events.Remove(Entry);
			throw;
		}
	}

	public override async Task SendMessagesAsync(IEnumerable<ServiceBusMessage> Messages, CancellationToken Cancel = default)
	{
		var List    = Messages.ToList();
		var Entries = List.Select(Record).ToList();

		try
		{
			await Inner.SendMessagesAsync(List, Cancel);
		}
		catch
		{
			Entries.ForEach(Events.Remove);
			throw;
		}
	}

	// A batch is opaque once messages are added to it, so batches are handed on unrecorded.
	public override Task SendMessagesAsync(ServiceBusMessageBatch MessageBatch, CancellationToken Cancel = default) =>
		Inner.SendMessagesAsync(MessageBatch, Cancel);

	public override ValueTask<ServiceBusMessageBatch> CreateMessageBatchAsync(CancellationToken Cancel = default) =>
		Inner.CreateMessageBatchAsync(Cancel);

	public override ValueTask<ServiceBusMessageBatch> CreateMessageBatchAsync(CreateMessageBatchOptions Options, CancellationToken Cancel = default) =>
		Inner.CreateMessageBatchAsync(Options, Cancel);

	public override Task<long> ScheduleMessageAsync(ServiceBusMessage Message, DateTimeOffset ScheduledEnqueueTime, CancellationToken Cancel = default) =>
		Inner.ScheduleMessageAsync(Message, ScheduledEnqueueTime, Cancel);

	public override Task<IReadOnlyList<long>> ScheduleMessagesAsync(IEnumerable<ServiceBusMessage> Messages, DateTimeOffset ScheduledEnqueueTime, CancellationToken Cancel = default) =>
		Inner.ScheduleMessagesAsync(Messages, ScheduledEnqueueTime, Cancel);

	public override Task CancelScheduledMessageAsync(long SequenceNumber, CancellationToken Cancel = default) =>
		Inner.CancelScheduledMessageAsync(SequenceNumber, Cancel);

	public override Task CancelScheduledMessagesAsync(IEnumerable<long> SequenceNumbers, CancellationToken Cancel = default) =>
		Inner.CancelScheduledMessagesAsync(SequenceNumbers, Cancel);

	public override Task CloseAsync(CancellationToken Cancel = default) => Inner.CloseAsync(Cancel);

	public override ValueTask DisposeAsync() => Inner.DisposeAsync();

	private PublishedEvent Record(ServiceBusMessage Message)
	{
		if (string.IsNullOrEmpty(Message.MessageId))
			Message.MessageId = Guid.NewGuid().ToString();

		return Events.Record(
			Message.MessageId,
			string.IsNullOrEmpty(Message.Subject) ? "orders" : Message.Subject,
			Accessor.HttpContext?.User.Identity?.Name ?? "system",
			Message.ContentType,
			Message.Body.ToString(),
			Message.ApplicationProperties);
	}
}

public static class RecordingServiceBusSenderExtensions
{
	/// <summary>
	/// Replaces the <see cref="ServiceBusSender"/> that <c>AddServiceBusSender</c> registered
	/// with a <see cref="RecordingServiceBusSender"/> around it. Call it right after that.
	/// </summary>
	public static IServiceCollection AddRecordingServiceBusSender(this IServiceCollection Services)
	{
		var Registration = Services.Last(Service => Service.ServiceType == typeof(ServiceBusSender));

		Services.Remove(Registration);
		Services.AddHttpContextAccessor();
		Services.AddSingleton<PublishedEventStore>();
		Services.AddSingleton<ServiceBusSender>(Provider => new RecordingServiceBusSender(
			(ServiceBusSender)Registration.ImplementationFactory!(Provider),
			Provider.GetRequiredService<PublishedEventStore>(),
			Provider.GetRequiredService<IHttpContextAccessor>()));

		return Services;
	}
}
