using Microsoft.Win32;

namespace IpGuard.Core;

/// <summary>
/// Перехват запуска через Image File Execution Options: Windows сама передаёт любой запуск
/// выбранного exe нашему перехватчику (с ярлыка, из Пуска, из других программ).
/// UseFilter + FilterFullPath ограничивают перехват точным путём, а не всеми exe с тем же именем.
/// </summary>
public static class Ifeo
{
    const string Root = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    const string SubPrefix = "IpGuard_";
    const string OwnsUseFilter = "IpGuardOwnsUseFilter";

    public static void Apply(IEnumerable<string> exePaths, string launcherPath)
    {
        RemoveAll();
        using var root = Registry.LocalMachine.OpenSubKey(Root, writable: true)
                         ?? throw new InvalidOperationException("IFEO key missing");
        foreach (var path in exePaths.Select(PathUtil.Normalize).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var exeName = Path.GetFileName(path);
            using var key = root.CreateSubKey(exeName, writable: true);
            if (key.GetValue("UseFilter") is null)
            {
                key.SetValue("UseFilter", 1, RegistryValueKind.DWord);
                key.SetValue(OwnsUseFilter, 1, RegistryValueKind.DWord);
            }
            var subName = SubPrefix + Convert.ToHexString(
                System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(path.ToLowerInvariant())))[..16];
            using var sub = key.CreateSubKey(subName, writable: true);
            sub.SetValue("FilterFullPath", path, RegistryValueKind.String);
            sub.SetValue("Debugger", $"\"{launcherPath}\"", RegistryValueKind.String);
        }
    }

    public static void RemoveAll()
    {
        using var root = Registry.LocalMachine.OpenSubKey(Root, writable: true);
        if (root is null) return;
        foreach (var exeName in root.GetSubKeyNames())
        {
            using var key = root.OpenSubKey(exeName, writable: true);
            if (key is null) continue;
            var ours = key.GetSubKeyNames().Where(n => n.StartsWith(SubPrefix, StringComparison.Ordinal)).ToList();
            foreach (var n in ours) key.DeleteSubKeyTree(n, throwOnMissingSubKey: false);
            if (key.GetValue(OwnsUseFilter) is not null)
            {
                key.DeleteValue(OwnsUseFilter, false);
                bool othersUseFilter = key.GetSubKeyNames().Length > 0;
                if (!othersUseFilter) key.DeleteValue("UseFilter", false);
            }
            bool empty = key.GetSubKeyNames().Length == 0 && key.GetValueNames().Length == 0;
            if (empty && (ours.Count > 0)) root.DeleteSubKey(exeName, throwOnMissingSubKey: false);
        }
    }
}
