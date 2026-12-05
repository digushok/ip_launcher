using System.Diagnostics;
using IpGuard.Core;
using IpGuard.Service;
using Microsoft.Win32;

// Служебные команды для установщика/деинсталлятора (запускаются от администратора).
if (args.Length > 0)
{
    switch (args[0])
    {
        case "--cleanup":
            Cleanup();
            return 0;
        case "--init":
            ConfigStore.EnsureDataDir();
            return 0;
        case "--uninstall":
            return Uninstall();
    }
}

var builder = Host.CreateApplicationBuilder(args);
builder.Logging.ClearProviders(); // никаких журналов — конфиденциальность
builder.Services.AddWindowsService(o => o.ServiceName = "IpGuard");
builder.Services.AddSingleton<GuardState>();
builder.Services.AddHostedService<GuardWorker>();
builder.Build().Run();
return 0;

// Полностью убрать следы: перехват запуска и сетевые фильтры.
static void Cleanup()
{
    try { Ifeo.RemoveAll(); } catch (Exception e) { Console.Error.WriteLine("IFEO: " + e.Message); }
    try { WfpManager.RemoveAll(); } catch (Exception e) { Console.Error.WriteLine("WFP: " + e.Message); }
}

// Удаление из «Программы и компоненты».
static int Uninstall()
{
    Sc("stop IpGuard");
    for (int i = 0; i < 30 && Process.GetProcessesByName("IpGuard.Service").Length > 1; i++) Thread.Sleep(500);
    foreach (var p in Process.GetProcessesByName("IpGuard.Service"))
        if (p.Id != Environment.ProcessId) try { p.Kill(); } catch { }

    Cleanup();
    Sc("delete IpGuard");
    try { File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "IpGuard.lnk")); } catch { }
    try { Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\IpGuard", false); } catch { }
    try { Directory.Delete(ConfigStore.DataDir, true); } catch { }

    // Свою папку удалить, пока exe запущен, нельзя — поручаем это cmd после выхода.
    var dir = AppContext.BaseDirectory.TrimEnd('\\');
    Process.Start(new ProcessStartInfo("cmd.exe", $"/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"{dir}\"")
    {
        UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetTempPath(),
    });
    return 0;

    static void Sc(string a)
    {
        using var p = Process.Start(new ProcessStartInfo("sc.exe", a) { UseShellExecute = false, CreateNoWindow = true });
        p?.WaitForExit();
    }
}
