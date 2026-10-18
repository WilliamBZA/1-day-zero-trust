using Azure.Messaging.ServiceBus;

namespace AzureServiceBusHelper;

// A message that was locked while the startup purge ran shows up once its lock
// expires. It belongs to the previous run, so it is removed here instead of
// reaching the Worker.
public sealed class PurgingServiceBusProcessor(ServiceBusClient Client, ServiceBusOptions Options, ServiceBusPurger Purger)
	: ServiceBusProcessor(Client, Options.QueueName, new() { MaxConcurrentCalls = Options.MaxConcurrentCalls })
{
	protected override async Task OnProcessMessageAsync(ProcessMessageEventArgs Args)
	{
		if (Purger.IsLeftover(Args.Message))
		{
			await Args.CompleteMessageAsync(Args.Message);
			Purger.CountLeftover();
			return;
		}

		await base.OnProcessMessageAsync(Args);
	}
}
