using System.Text;
using Azure.Messaging.ServiceBus;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using ReportsService;
using ReportsService.Data;
using ReportsService.Services;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

// Report storage
builder.Services.AddSingleton<ReportStore>();
builder.Services.AddSingleton<ProcessingErrorStore>();
builder.Services.AddSingleton<EncryptionService>();

// OBO token validation parameters (used by Worker to validate incoming tokens)
builder.Services.AddSingleton(new TokenValidationParameters
{
    ValidIssuer              = builder.Configuration["OboToken:Issuer"],
    ValidAudience            = builder.Configuration["OboToken:Audience"],
    IssuerSigningKey         = new SymmetricSecurityKey(
        Encoding.UTF8.GetBytes(builder.Configuration["OboToken:SigningKey"]!)),
    ValidateIssuer           = true,
    ValidateAudience         = true,
    ValidateIssuerSigningKey = true,
    ValidateLifetime         = false,
});

// Service token validation parameters (keyed — used by Worker to verify sender identity)
builder.Services.AddKeyedSingleton("ServiceToken", new TokenValidationParameters
{
    ValidIssuer              = builder.Configuration["ServiceToken:Issuer"],
    ValidAudience            = builder.Configuration["ServiceToken:Audience"],
    IssuerSigningKey         = new SymmetricSecurityKey(
        Encoding.UTF8.GetBytes(builder.Configuration["ServiceToken:SigningKey"]!)),
    ValidateIssuer           = true,
    ValidateAudience         = true,
    ValidateIssuerSigningKey = true,
    ValidateLifetime         = false,
});

builder.Services.AddServiceBusProcessor(builder.Configuration);

builder.Services.AddSingleton<Worker>();

var app = builder.Build();

app.MapDefaultEndpoints();

app.MapGet("/reports", (ReportStore store) => store.All);

// Pipeline status, maintenance mode, a peek at the dead-letter queue and the
// exceptions the processor raised — the Audit log page in the Web app reads these.
app.MapGet("/reports/status", (Worker Processor, ServiceBusOptions Options, ServiceBusPurger Purger) =>
    PipelineStatus(Processor, Options, Purger));

app.MapPost("/reports/processing", async (ProcessingRequest Request, Worker Processor, ServiceBusOptions Options, ServiceBusPurger Purger) =>
{
    if (Request.Paused)
        await Processor.PauseAsync();
    else
        await Processor.ResumeAsync();

    return PipelineStatus(Processor, Options, Purger);
});

app.MapGet("/reports/dead-letters", async (ServiceBusClient Client, ServiceBusOptions Options, CancellationToken Cancel) =>
{
    await using var Receiver = Client.CreateReceiver(
        Options.QueueName,
        new ServiceBusReceiverOptions { SubQueue = SubQueue.DeadLetter });

    // Peeking locks and removes nothing. Peek returns oldest first, so page
    // through the sub-queue and keep the newest twenty.
    List<ServiceBusReceivedMessage> Newest = [];
    long Next = 0;

    while (true)
    {
        var Batch = await Receiver.PeekMessagesAsync(100, Next, Cancel);
        if (Batch.Count == 0) break;

        Next   = Batch[^1].SequenceNumber + 1;
        Newest = [.. Newest.Concat(Batch).OrderByDescending(m => m.SequenceNumber).Take(20)];
    }

    return Newest.Select(m => new
    {
        MessageId      = m.MessageId,
        Subject        = m.Subject,
        Reason         = m.DeadLetterReason,
        Description    = m.DeadLetterErrorDescription,
        EnqueuedTime   = m.EnqueuedTime,
        SequenceNumber = m.SequenceNumber
    });
});

app.MapGet("/reports/errors", (ProcessingErrorStore Errors) => Errors.All);

// Wire up the Service Bus processor to the Worker when the host starts/stops
app.Lifetime.ApplicationStarted.Register(() =>
{
    var worker = app.Services.GetRequiredService<Worker>();
    _ = worker.StartAsync(app.Services);
});

app.Lifetime.ApplicationStopping.Register(() =>
{
    var worker = app.Services.GetRequiredService<Worker>();
    _ = worker.StopAsync();
});

app.Run();

static object PipelineStatus(Worker Processor, ServiceBusOptions Options, ServiceBusPurger Purger) => new
{
    Paused        = Processor.IsPaused,
    QueueName     = Options.QueueName,
    PurgedAtStart = Purger.Result
};

record ProcessingRequest(bool Paused);
