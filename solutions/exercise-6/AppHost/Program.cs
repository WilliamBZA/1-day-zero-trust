var builder = DistributedApplication.CreateBuilder(args);

var ordersApi = builder.AddProject<Projects.OrdersApi>("ordersapi");

builder.AddProject<Projects.ReportsService>("reportsservice");

builder.AddProject<Projects.Web>("web")
    .WithReference(ordersApi)
    .WaitFor(ordersApi);

builder.Build().Run();
