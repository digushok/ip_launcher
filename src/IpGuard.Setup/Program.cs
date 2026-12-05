using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace IpGuard.Setup;

/// <summary>
/// Установщик/деинсталлятор IpGuard одним файлом.
///   IpGuard-Setup.exe              — установить (или переустановить/удалить, если уже установлен)
///   IpGuard-Setup.exe /install     — установить без вопросов
///   IpGuard-Setup.exe /uninstall   — удалить без вопросов
/// </summary>
static class Program
{
    const string ServiceName = "IpGuard";
    const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\IpGuard";
    static readonly string InstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "IpGuard");
    static readonly string DataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IpGuard");
    static readonly string Shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "IpGuard.lnk");

    // Системные окна сообщений Windows — без WinForms, чтобы установщик был компактным.
    enum DialogResult { OK = 1, Cancel = 2, Yes = 6, No = 7 }
    enum MessageBoxButtons : uint { OK = 0, OKCancel = 1, YesNoCancel = 3, YesNo = 4 }
    enum MessageBoxIcon : uint { Error = 0x10, Question = 0x20, Information = 0x40 }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    static class MessageBox
    {
        public static DialogResult Show(string text, string caption, MessageBoxButtons b, MessageBoxIcon i) =>
            (DialogResult)MessageBoxW(IntPtr.Zero, text, caption, (uint)b | (uint)i | 0x10000 /* SETFOREGROUND */);
    }

    static int Main(string[] args)
    {
        bool quiet = args.Any(a => a.Equals("/quiet", StringComparison.OrdinalIgnoreCase));
        string mode = args.FirstOrDefault(a => a is "/install" or "/uninstall") ?? "";

        try
        {
            if (mode == "")
            {
                bool installed = File.Exists(Path.Combine(InstallDir, "IpGuard.Service.exe"));
                if (installed)
                {
                    var r = MessageBox.Show(
                        "IpGuard уже установлен.\n\nДа — переустановить (настройки сохранятся)\nНет — удалить\nОтмена — выйти",
                        "IpGuard", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
                    mode = r switch { DialogResult.Yes => "/install", DialogResult.No => "/uninstall", _ => "" };
                }
                else
                {
                    var r = MessageBox.Show("Установить IpGuard?", "IpGuard", MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
                    mode = r == DialogResult.OK ? "/install" : "";
                }
                if (mode == "") return 0;
            }

            if (mode == "/install")
            {
                Install();
                if (!quiet)
                {
                    var r = MessageBox.Show("IpGuard установлен, служба запущена.\n\nОткрыть настройки сейчас?",
                        "IpGuard", MessageBoxButtons.YesNo, MessageBoxIcon.Information);
                    if (r == DialogResult.Yes)
                        Process.Start(new ProcessStartInfo(Path.Combine(InstallDir, "IpGuard.Config.exe")) { UseShellExecute = true });
                }
            }
            else
            {
                Uninstall();
                if (!quiet) MessageBox.Show("IpGuard удалён.", "IpGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            return 0;
        }
        catch (Exception e)
        {
            if (!quiet) MessageBox.Show("Ошибка: " + e.Message, "IpGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
            else Console.Error.WriteLine(e);
            return 1;
        }
    }

    static void Install()
    {
        using var payload = typeof(Program).Assembly.GetManifestResourceStream("payload.zip")
                            ?? throw new InvalidOperationException("в установщике нет файлов программы");

        StopService();
        Directory.CreateDirectory(InstallDir);
        using (var zip = new ZipArchive(payload, ZipArchiveMode.Read))
            foreach (var entry in zip.Entries)
            {
                var dest = Path.GetFullPath(Path.Combine(InstallDir, entry.FullName));
                if (!dest.StartsWith(InstallDir, StringComparison.OrdinalIgnoreCase)) continue;
                if (entry.FullName.EndsWith('/')) { Directory.CreateDirectory(dest); continue; }
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                entry.ExtractToFile(dest, overwrite: true);
            }

        // Менять файлы программы — только SYSTEM и администраторы; читать и запускать — все пользователи
        // (перехватчик запускается от имени пользователя).
        Run("icacls", $"\"{InstallDir}\" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /T /Q");

        var svcExe = Path.Combine(InstallDir, "IpGuard.Service.exe");
        Run(svcExe, "--init");

        if (!ServiceExists())
            Run("sc.exe", $"create {ServiceName} binPath= \"\\\"{svcExe}\\\"\" start= auto obj= LocalSystem DisplayName= IpGuard");
        Run("sc.exe", $"config {ServiceName} start= auto depend= BFE", check: false);
        Run("sc.exe", $"description {ServiceName} \"Network policy for selected applications\"", check: false);
        Run("sc.exe", $"failure {ServiceName} reset= 0 actions= restart/1000/restart/1000/restart/1000", check: false);
        Run("sc.exe", $"failureflag {ServiceName} 1", check: false);
        Run("sc.exe", $"start {ServiceName}", check: false);

        CreateShortcut(Path.Combine(InstallDir, "IpGuard.Config.exe"));

        using var key = Registry.LocalMachine.CreateSubKey(UninstallKey);
        key.SetValue("DisplayName", "IpGuard");
        key.SetValue("DisplayVersion", typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "");
        key.SetValue("Publisher", "IpGuard");
        key.SetValue("InstallLocation", InstallDir);
        key.SetValue("DisplayIcon", Path.Combine(InstallDir, "IpGuard.Config.exe"));
        key.SetValue("UninstallString", $"\"{svcExe}\" --uninstall");
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
    }

    static void Uninstall()
    {
        var svcExe = Path.Combine(InstallDir, "IpGuard.Service.exe");
        StopService();
        // Снять перехват запуска и сетевые фильтры — иначе выбранные программы останутся без сети.
        if (File.Exists(svcExe)) Run(svcExe, "--cleanup", check: false);
        Run("sc.exe", $"delete {ServiceName}", check: false);
        try { File.Delete(Shortcut); } catch { }
        try { Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, false); } catch { }
        try { Directory.Delete(DataDir, true); } catch { }
        try { Directory.Delete(InstallDir, true); } catch { }
    }

    static bool ServiceExists() =>
        Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{ServiceName}") is not null;

    static void StopService()
    {
        if (!ServiceExists()) return;
        Run("sc.exe", $"stop {ServiceName}", check: false);
        for (int i = 0; i < 30; i++)
        {
            if (!Process.GetProcessesByName("IpGuard.Service").Any()) return;
            Thread.Sleep(500);
        }
        foreach (var p in Process.GetProcessesByName("IpGuard.Service")) try { p.Kill(); } catch { }
    }

    static void CreateShortcut(string target)
    {
        try
        {
            var ps = $"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{Shortcut}');" +
                     $"$s.TargetPath='{target}';$s.WorkingDirectory='{InstallDir}';$s.Save()";
            Run("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{ps}\"", check: false);
        }
        catch { /* ярлык не критичен */ }
    }

    static void Run(string exe, string args, bool check = true)
    {
        var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true };
        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"не удалось запустить {exe}");
        p.WaitForExit();
        if (check && p.ExitCode != 0) throw new InvalidOperationException($"{Path.GetFileName(exe)} {args} → код {p.ExitCode}");
    }
}
