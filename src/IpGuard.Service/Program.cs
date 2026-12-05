using IpGuard.Core;
using IpGuard.Service;

// Служебные команды для установщика/деинсталлятора (запускаются от администратора).
if (args.Length > 0)
{
    switch (args[0])
    {
        case "--cleanup":
            // Полностью убрать следы: перехват запуска и сетевые фильтры.
            try { Ifeo.RemoveAll(); } catch (Exception e) { Console.Error.WriteLine("IFEO: " + e.Message); }
            try { WfpManager.RemoveAll(); } catch (Exception e) { Console.Error.WriteLine("WFP: " + e.Message); }
            return 0;
        case "--init":
            ConfigStore.EnsureDataDir();
            return 0;
    }
}

var builder = Host.CreateApplicationBuilder(args);
builder.Logging.ClearProviders(); // никаких журналов — конфиденциальность
builder.Services.AddWindowsService(o => o.ServiceName = "IpGuard");
builder.Services.AddSingleton<GuardState>();
builder.Services.AddHostedService<GuardWorker>();
builder.Build().Run();
return 0;
