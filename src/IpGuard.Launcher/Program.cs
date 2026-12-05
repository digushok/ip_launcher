using System.Runtime.InteropServices;
using IpGuard.Core;

namespace IpGuard.Launcher;

/// <summary>
/// Перехватчик запуска (вызывается Windows через IFEO вместо выбранного exe).
/// Спрашивает службу, можно ли запускать; если да — запускает оригинал так,
/// чтобы IFEO не сработал повторно (флаг отладки + немедленное отсоединение).
/// Если служба недоступна — НЕ запускает (безопасный режим по умолчанию).
/// Окон не показывает.
/// </summary>
static class Program
{
    static int Main()
    {
        var original = StripOwnExe(Environment.CommandLine);
        var target = ResolveTarget(original);
        if (target is null) return 2;

        string decision;
        try
        {
            var resp = PipeClient.SendAsync(Protocol.QueryPipe, new Request { Cmd = "check", Path = target }, 25000)
                                 .GetAwaiter().GetResult();
            decision = resp.Decision ?? Protocol.DecisionDeny;
        }
        catch
        {
            decision = Protocol.DecisionDeny;
        }
        if (decision != Protocol.DecisionAllow) return 1;

        return Launch(target, original);
    }

    /// <summary>Убрать из командной строки путь к самому перехватчику.</summary>
    static string StripOwnExe(string cmd)
    {
        cmd = cmd.TrimStart();
        if (cmd.StartsWith('"'))
        {
            int end = cmd.IndexOf('"', 1);
            return end < 0 ? "" : cmd[(end + 1)..].TrimStart();
        }
        int sp = cmd.IndexOf(' ');
        return sp < 0 ? "" : cmd[(sp + 1)..].TrimStart();
    }

    /// <summary>Найти exe по исходной командной строке так же, как это делает CreateProcess.</summary>
    static string? ResolveTarget(string cmd)
    {
        if (cmd.Length == 0) return null;
        if (cmd.StartsWith('"'))
        {
            int end = cmd.IndexOf('"', 1);
            var p = end < 0 ? cmd[1..] : cmd[1..end];
            return Existing(p);
        }
        // Без кавычек: «C:\Program Files\App\app.exe -x» — пробуем всё более длинные префиксы.
        var parts = cmd.Split(' ');
        for (int i = 1; i <= parts.Length; i++)
        {
            var found = Existing(string.Join(' ', parts.Take(i)));
            if (found is not null) return found;
        }
        return null;
    }

    static string? Existing(string p)
    {
        foreach (var c in new[] { p, p + ".exe" })
        {
            if (Path.IsPathRooted(c) && File.Exists(c)) return Path.GetFullPath(c);
            if (!Path.IsPathRooted(c))
            {
                var local = Path.Combine(Environment.CurrentDirectory, c);
                if (File.Exists(local)) return Path.GetFullPath(local);
                foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    try
                    {
                        var full = Path.Combine(dir.Trim(), c);
                        if (File.Exists(full)) return Path.GetFullPath(full);
                    }
                    catch { }
                }
            }
        }
        return null;
    }

    static int Launch(string app, string cmdLine)
    {
        GetStartupInfoW(out var si);
        si.cb = Marshal.SizeOf<STARTUPINFO>();
        const uint DEBUG_ONLY_THIS_PROCESS = 0x2, CREATE_UNICODE_ENVIRONMENT = 0x400;
        var cmd = new System.Text.StringBuilder(cmdLine.Length == 0 ? $"\"{app}\"" : cmdLine);

        if (!CreateProcessW(app, cmd, IntPtr.Zero, IntPtr.Zero, false,
                DEBUG_ONLY_THIS_PROCESS | CREATE_UNICODE_ENVIRONMENT, IntPtr.Zero, null, ref si, out var pi))
        {
            int err = Marshal.GetLastWin32Error();
            return err == 0 ? 3 : err;
        }
        // Отсоединиться как отладчик, не убивая процесс: дальше он живёт сам по себе.
        DebugSetProcessKillOnExit(false);
        DebugActiveProcessStop(pi.dwProcessId);
        CloseHandle(pi.hThread);

        // Ждём завершения, чтобы вызывающая сторона получила настоящий код выхода.
        WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
        GetExitCodeProcess(pi.hProcess, out var code);
        CloseHandle(pi.hProcess);
        return (int)code;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb; public IntPtr lpReserved; public IntPtr lpDesktop; public IntPtr lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern void GetStartupInfoW(out STARTUPINFO si);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessW(string app, System.Text.StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string? dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] static extern bool DebugSetProcessKillOnExit(bool kill);
    [DllImport("kernel32.dll")] static extern bool DebugActiveProcessStop(int pid);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
}
