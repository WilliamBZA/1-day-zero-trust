using System.Text;
using Azure.Messaging.ServiceBus;
using Microsoft.IdentityModel.Tokens;
using AzureServiceBusHelper;
using ReportsService;
using ReportsService.Data;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

// Report storage
builder.Services.AddSingleton<ReportStore>();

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
    // No clock-skew allowance: the handler's default is five minutes, which would keep
    // accepting a token that expired minutes ago. Expiry means expiry.
    ClockSkew                = TimeSpan.Zero,
    // ── Exercise 7, TODO 2 ────────────────────────────────────────────────────
    // GOAL: Disable automatic JWT lifetime validation here. The Worker (TODO 3)
    // will perform time-anchored validation against the Service Bus EnqueuedTime
    // instead of the wall clock, so tokens processed after their exp are still
    // accepted — provided they were valid at the moment of sending.
    //
    // HINT 1 — Change the ValidateLifetime property from true to false.
    // HINT 2 — See solutions/exercise-7/ for the full implementation.
    //
    // YOUR CODE STARTS HERE ↓
    ValidateLifetime         = true,  // TODO 2: change to false
    // YOUR CODE ENDS HERE ↑
    // ─────────────────────────────────────────────────────────────────────────
});

builder.Services.AddServiceBusProcessor(builder.Configuration);

builder.Services.AddSingleton<Worker>();

var app = builder.Build();

app.MapDefaultEndpoints();

app.MapGet("/reports", (ReportStore store) => store.All);

// Pipeline status, maintenance mode and a peek at the dead-letter queue — the
// Audit log page in the Web app reads these.
app.MapGet("/reports/status", (Worker Processor, TokenValidationParameters Validation, ServiceBusOptions Options, ServiceBusPurger Purger) =>
    PipelineStatus(Processor, Validation, Options, Purger));

app.MapPost("/reports/processing", async (ProcessingRequest Request, Worker Processor, TokenValidationParameters Validation, ServiceBusOptions Options, ServiceBusPurger Purger) =>
{
    if (Request.Paused)
        await Processor.PauseAsync();
    else
        await Processor.ResumeAsync();

    return PipelineStatus(Processor, Validation, Options, Purger);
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

static object PipelineStatus(Worker Processor, TokenValidationParameters Validation, ServiceBusOptions Options, ServiceBusPurger Purger) => new
{
    ValidateLifetime = Validation.ValidateLifetime,
    Paused           = Processor.IsPaused,
    QueueName        = Options.QueueName,
    PurgedAtStart    = Purger.Result
};

record ProcessingRequest(bool Paused);
