var builder = DistributedApplication.CreateBuilder(args);

var ordersApi = builder.AddProject<Projects.OrdersApi>("ordersapi");

var reportsService = builder.AddProject<Projects.ReportsService>("reportsservice");

builder.AddProject<Projects.Web>("web")
    .WithReference(ordersApi)
    .WithReference(reportsService)
    .WaitFor(ordersApi);

builder.Build().Run();
