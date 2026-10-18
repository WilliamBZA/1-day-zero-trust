using Azure.Messaging.ServiceBus;
using Microsoft.Extensions.Logging;

namespace AzureServiceBusHelper;

public sealed record class ServiceBusPurgeResult(int Active, int DeadLettered, DateTimeOffset At, string? Error);

public sealed class ServiceBusPurger(ServiceBusClient Client, ServiceBusOptions Options, ILogger<ServiceBusPurger> Logger)
{
	private static readonly TimeSpan PurgeTimeout = TimeSpan.FromSeconds(20);

	private readonly Lock Gate = new();
	private DateTimeOffset? StartedAt;

	public ServiceBusPurgeResult? Result { get; private set; }

	public bool IsLeftover(ServiceBusReceivedMessage Message) =>
		StartedAt is { } Start && Message.EnqueuedTime < Start;

	public void CountLeftover()
	{
		lock (Gate)
		{
			Result = Result! with { Active = Result.Active + 1 };
		}

		Logger.LogInformation("Removed a message from '{QueueName}' that was locked during the startup purge", Options.QueueName);
	}

	public async Task PurgeAsync(CancellationToken Cancel)
	{
		StartedAt = DateTimeOffset.UtcNow;

		using var Timeout = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Timeout.CancelAfter(PurgeTimeout);

		var Active = 0;
		var DeadLettered = 0;

		try
		{
			await PurgeSubQueueAsync(SubQueue.None, Count => Active += Count, Timeout.Token);
			await PurgeSubQueueAsync(SubQueue.DeadLetter, Count => DeadLettered += Count, Timeout.Token);

			Result = new(Active, DeadLettered, DateTimeOffset.UtcNow, null);
			Logger.LogInformation("Removed {Active} messages and {DeadLettered} dead letters from '{QueueName}' before processing started", Active, DeadLettered, Options.QueueName);
		}
		catch (Exception Ex)
		{
			var Error = Ex is OperationCanceledException && !Cancel.IsCancellationRequested
				? $"The purge did not finish within {PurgeTimeout.TotalSeconds:0} seconds"
				: Ex.Message;

			Result = new(Active, DeadLettered, DateTimeOffset.UtcNow, Error);
			Logger.LogWarning(Ex, "Could not empty Service Bus queue '{QueueName}' before processing started; removed {Active} messages and {DeadLettered} dead letters before giving up: {Error}", Options.QueueName, Active, DeadLettered, Error);
		}
	}

	// Azure.Messaging.ServiceBus 7.21.0 keeps PurgeMessagesAsync internal, so the purge is a receive-and-delete
	// drain that stops at the first empty batch.
	private async Task PurgeSubQueueAsync(SubQueue Target, Action<int> Removed, CancellationToken Cancel)
	{
		await using var Drainer = Client.CreateReceiver(Options.QueueName, new ServiceBusReceiverOptions { SubQueue = Target, ReceiveMode = ServiceBusReceiveMode.ReceiveAndDelete });

		while (true)
		{
			var Batch = await Drainer.ReceiveMessagesAsync(250, TimeSpan.FromSeconds(1), Cancel);

			if (Batch.Count == 0)
			{
				return;
			}

			Removed(Batch.Count);
		}
	}
}
