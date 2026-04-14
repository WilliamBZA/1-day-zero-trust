using Azure.Messaging.ServiceBus.Administration;
using Microsoft.Extensions.Logging;

namespace AzureServiceBusHelper;

public sealed class ServiceBusProvisioner
{
    private readonly ServiceBusAdministrationClient _adminClient;
    private readonly ServiceBusOptions _options;
    private readonly ILogger<ServiceBusProvisioner> _logger;

    public ServiceBusProvisioner(
        ServiceBusOptions options,
        ILogger<ServiceBusProvisioner> logger)
    {
        _options = options;
        _logger = logger;
        _adminClient = new ServiceBusAdministrationClient(options.ConnectionString);
    }

    public async Task EnsureQueueAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var queueExists = await _adminClient.QueueExistsAsync(_options.QueueName, cancellationToken);

            if (!queueExists.Value)
            {
                _logger.LogInformation("Creating Service Bus queue '{QueueName}'", _options.QueueName);
                await _adminClient.CreateQueueAsync(_options.QueueName, cancellationToken);
                _logger.LogInformation("Service Bus queue '{QueueName}' created successfully", _options.QueueName);
            }
            else
            {
                _logger.LogDebug("Service Bus queue '{QueueName}' already exists", _options.QueueName);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to provision Service Bus queue '{QueueName}'. Ensure the queue exists manually.", _options.QueueName);
        }
    }
}
