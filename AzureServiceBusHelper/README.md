# Azure Service Bus Helper

Shared library for Azure Service Bus integration across workshop exercises. Eliminates manual Azure Portal queue creation by auto-provisioning the `orders-reported` queue on application startup.

## Features

- **Auto-provisioning**: Creates the Service Bus queue automatically when the app starts (enabled by default)
- **Startup purge**: The processor host empties the queue and its dead-letter sub-queue before it starts processing, so a run never sees a previous run's messages (enabled by default; the sender never purges)
- **DI integration**: One-line registration for sender (OrdersApi) or processor (ReportsService)
- **Connection string resolution**: Reads from config first, falls back to `SERVICEBUS_CONNECTION_STRING` environment variable
- **Graceful fallback**: If admin permissions are unavailable, logs a warning but doesn't crash — assumes the queue already exists

## Usage

### 1. Add project reference

**From exercise projects** (`exercise-N/OrdersApi/` or `exercise-N/ReportsService/`):
```xml
<ProjectReference Include="..\..\AzureServiceBusHelper\AzureServiceBusHelper.csproj" />
```

**From solution projects** (`solutions/exercise-N/OrdersApi/` or `solutions/exercise-N/ReportsService/`):
```xml
<ProjectReference Include="..\..\..\AzureServiceBusHelper\AzureServiceBusHelper.csproj" />
```

### 2. Configure appsettings.json

```json
{
  "ServiceBus": {
    "ConnectionString": "Endpoint=sb://your-namespace.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=your-key",
    "QueueName": "orders-reported",
    "AutoProvision": true,
    "PurgeOnStart": true,
    "MaxConcurrentCalls": 1
  }
}
```

### 3. Register in Program.cs

**OrdersApi (sender):**
```csharp
builder.Services.AddServiceBusSender(builder.Configuration);
```

**ReportsService (processor):**
```csharp
builder.Services.AddServiceBusProcessor(builder.Configuration);
```

### 4. Inject where needed

**OrdersApi:**
```csharp
public class OrdersEndpoints
{
    private readonly ServiceBusSender _sender;

    public OrdersEndpoints(ServiceBusSender sender)
    {
        _sender = sender;
    }
}
```

**ReportsService:**
```csharp
public class Worker : BackgroundService
{
    private readonly ServiceBusProcessor _processor;

    public Worker(ServiceBusProcessor processor)
    {
        _processor = processor;
    }
}
```

## Configuration Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `ConnectionString` | string | *(required)* | Azure Service Bus namespace connection string |
| `QueueName` | string | `orders-reported` | Name of the queue to send/receive from |
| `AutoProvision` | bool | `true` | Automatically create the queue on startup if it doesn't exist |
| `PurgeOnStart` | bool | `true` | Empty the queue and its dead-letter sub-queue when the processor host starts; sender ignores it |
| `MaxConcurrentCalls` | int | `1` | Maximum concurrent message processing calls (processor only) |

## Connection String Sources

Resolved in priority order:
1. `ServiceBus:ConnectionString` in appsettings.json
2. `SERVICEBUS_CONNECTION_STRING` environment variable

## Auto-Provisioning

When `AutoProvision` is `true` (default), the library:
1. Checks if the queue exists using `ServiceBusAdministrationClient`
2. Creates it if it doesn't exist
3. Logs a warning (not an error) if admin permissions are unavailable

This means the first time you run an exercise, the queue is created automatically. Subsequent runs detect the existing queue and skip creation.

### Disabling Auto-Provisioning

Set `AutoProvision: false` in appsettings.json. The queue must exist beforehand.

## Startup purge

When `PurgeOnStart` is `true` (default), `AddServiceBusProcessor` registers a startup step that runs after auto-provisioning and:
1. Drains the queue, then its dead-letter sub-queue, with a receive-and-delete receiver until a batch comes back empty
2. Logs `Removed {Active} messages and {DeadLettered} dead letters from '{QueueName}' before processing started`
3. Keeps the outcome in the `ServiceBusPurger` singleton (`Result`: `Active`, `DeadLettered`, `At`, `Error`; `null` when the purge is disabled), which endpoints can inject

It runs as a hosted service, so it finishes before the app accepts HTTP requests and before `ApplicationStarted`, where the processor is started. It is bounded to 20 seconds and never fatal: on a timeout or an error it logs a warning with the counts removed so far, records the error in `Result.Error`, and the app starts as usual. `AddServiceBusSender` never purges, whatever the setting.

### Messages locked by the previous run

A message the previous run was processing when it was stopped (Visual Studio's Stop kills the process) stays locked for the queue's lock duration, 60 seconds by default, and no receiver can see it until then, so the drain misses it. The `ServiceBusProcessor` that `AddServiceBusProcessor` registers is a `PurgingServiceBusProcessor`: when such a message turns up after its lock expires, it completes it without calling your handler, logs `Removed a message from '{QueueName}' that was locked during the startup purge` and adds it to `Result.Active`. A message counts as left over when it was enqueued before the purge began, so messages published after startup always reach the handler. With `PurgeOnStart: false` nothing is removed.

### Shared queues

The purge empties the whole queue. If several people or apps consume the same queue, one restart deletes everyone else's in-flight messages: set `PurgeOnStart: false` or give each consumer its own `QueueName`.
