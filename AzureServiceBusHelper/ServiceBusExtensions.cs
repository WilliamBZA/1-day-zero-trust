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

        // The sender only provisions; emptying the queue is the consumer's call.
        if (options.AutoProvision)
        {
            services.AddHostedService(sp => new StartupHostedService(CreateProvisioner(sp, options), purger: null));
        }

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

        // Hosted services finish StartAsync before ApplicationStarted, where every Worker starts the processor,
        // so the queue is empty before the first message is received.
        if (options.AutoProvision || options.PurgeOnStart)
        {
            services.AddHostedService(sp => new StartupHostedService(
                options.AutoProvision ? CreateProvisioner(sp, options) : null,
                options.PurgeOnStart ? sp.GetRequiredService<ServiceBusPurger>() : null));
        }

        services.AddSingleton<ServiceBusProcessor>(sp => new PurgingServiceBusProcessor(
            sp.GetRequiredService<ServiceBusClient>(), options, sp.GetRequiredService<ServiceBusPurger>()));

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

        services.AddSingleton<ServiceBusPurger>();
    }

    private static ServiceBusProvisioner CreateProvisioner(IServiceProvider sp, ServiceBusOptions options) =>
        new(options, sp.GetRequiredService<ILogger<ServiceBusProvisioner>>());
}

file sealed class StartupHostedService : IHostedService
{
    private readonly ServiceBusProvisioner? _provisioner;
    private readonly ServiceBusPurger? _purger;

    public StartupHostedService(ServiceBusProvisioner? provisioner, ServiceBusPurger? purger)
    {
        _provisioner = provisioner;
        _purger = purger;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (_provisioner is not null)
        {
            await _provisioner.EnsureQueueAsync(cancellationToken);
        }

        if (_purger is not null)
        {
            await _purger.PurgeAsync(cancellationToken);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
