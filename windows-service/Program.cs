using BioUnlock.Service;

if (args.Length > 0 && args[0].Equals("pair", StringComparison.OrdinalIgnoreCase))
{
    return await PairingCli.RunAsync();
}

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "BioUnlockService";
});

builder.Services.AddSingleton<CryptoVerifier>();
builder.Services.AddSingleton<UnlockPipeServer>();
builder.Services.AddHostedService<RelayWorker>();

var host = builder.Build();
await host.RunAsync();
return 0;
