namespace AzureServiceBusHelper;

public sealed class ServiceBusOptions
{
    public const string SectionName = "ServiceBus";

    public string ConnectionString { get; set; } = string.Empty;
    public string QueueName { get; set; } = "orders-reported";
    public bool AutoProvision { get; set; } = true;
    public bool PurgeOnStart { get; set; } = true;
    public int MaxConcurrentCalls { get; set; } = 1;
}
