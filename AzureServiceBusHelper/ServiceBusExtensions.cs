using Azure.Messaging.ServiceBus;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AzureServiceBusHelper;

public static class ServiceBusExtensions
{
    public static IServiceCollection AddServiceBusSender(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        var options = GetOptions(configuration);
        RegisterCommon(services, options);

        services.AddSingleton(sp =>
        {
            var client = sp.GetRequiredService<ServiceBusClient>();
            return client.CreateSender(options.QueueName);
        });

        return services;
    }

    public static IServiceCollection AddServiceBusProcessor(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        var options = GetOptions(configuration);
        RegisterCommon(services, options);

        services.AddSingleton(sp =>
        {
            var client = sp.GetRequiredService<ServiceBusClient>();
            return client.CreateProcessor(options.QueueName, new ServiceBusProcessorOptions
            {
                MaxConcurrentCalls = options.MaxConcurrentCalls,
            });
        });

        return services;
    }

    private static ServiceBusOptions GetOptions(IConfiguration configuration)
    {
        var options = new ServiceBusOptions();
        configuration.GetSection(ServiceBusOptions.SectionName).Bind(options);

        if (string.IsNullOrEmpty(options.ConnectionString))
        {
            options.ConnectionString =
                Environment.GetEnvironmentVariable("SERVICEBUS_CONNECTION_STRING")
                ?? throw new InvalidOperationException(
                    $"Service Bus connection string not found. Set '{ServiceBusOptions.SectionName}:ConnectionString' in configuration or the SERVICEBUS_CONNECTION_STRING environment variable.");
        }

        return options;
    }

    private static void RegisterCommon(IServiceCollection services, ServiceBusOptions options)
    {
        services.AddSingleton(options);

        services.AddSingleton(sp => new ServiceBusClient(options.ConnectionString));

        if (options.AutoProvision)
        {
            services.AddHostedService(sp =>
            {
                var provisioner = new ServiceBusProvisioner(
                    options,
                    sp.GetRequiredService<ILogger<ServiceBusProvisioner>>());
                return new ProvisioningHostedService(provisioner);
            });
        }
    }
}

file sealed class ProvisioningHostedService : IHostedService
{
    private readonly ServiceBusProvisioner _provisioner;

    public ProvisioningHostedService(ServiceBusProvisioner provisioner)
    {
        _provisioner = provisioner;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await _provisioner.EnsureQueueAsync(cancellationToken);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
