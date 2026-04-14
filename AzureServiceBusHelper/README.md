# Azure Service Bus Helper

Shared library for Azure Service Bus integration across workshop exercises. Eliminates manual Azure Portal queue creation by auto-provisioning the `orders-reported` queue on application startup.

## Features

- **Auto-provisioning**: Creates the Service Bus queue automatically when the app starts (enabled by default)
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
