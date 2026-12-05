using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace IpGuard.Core;

/// <summary>
/// Хранение настроек: %ProgramData%\IpGuard, доступ только SYSTEM и администраторам,
/// содержимое зашифровано DPAPI (область машины) с дополнительной энтропией.
/// </summary>
public static class ConfigStore
{
    public static readonly string DataDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IpGuard");

    static string ConfigPath => Path.Combine(DataDir, "config.bin");
    static readonly byte[] Entropy = Encoding.UTF8.GetBytes("IpGuard.v1.config");

    public static readonly JsonSerializerOptions Json = new() { WriteIndented = false };

    public static void EnsureDataDir()
    {
        var dir = Directory.CreateDirectory(DataDir);
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        dir.SetAccessControl(sec);
    }

    public static GuardConfig Load()
    {
        try
        {
            if (!File.Exists(ConfigPath)) return new GuardConfig();
            var plain = ProtectedData.Unprotect(File.ReadAllBytes(ConfigPath), Entropy, DataProtectionScope.LocalMachine);
            return JsonSerializer.Deserialize<GuardConfig>(plain, Json) ?? new GuardConfig();
        }
        catch
        {
            return new GuardConfig();
        }
    }

    public static void Save(GuardConfig cfg)
    {
        EnsureDataDir();
        var plain = JsonSerializer.SerializeToUtf8Bytes(cfg, Json);
        var enc = ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine);
        var tmp = ConfigPath + ".tmp";
        File.WriteAllBytes(tmp, enc);
        File.Move(tmp, ConfigPath, overwrite: true);
    }

    // Небольшие служебные файлы состояния (ключи WFP-фильтров и т.п.) — тоже под DPAPI.
    public static T? LoadState<T>(string name)
    {
        try
        {
            var p = Path.Combine(DataDir, name);
            if (!File.Exists(p)) return default;
            var plain = ProtectedData.Unprotect(File.ReadAllBytes(p), Entropy, DataProtectionScope.LocalMachine);
            return JsonSerializer.Deserialize<T>(plain, Json);
        }
        catch { return default; }
    }

    public static void SaveState<T>(string name, T value)
    {
        EnsureDataDir();
        var enc = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(value, Json), Entropy, DataProtectionScope.LocalMachine);
        File.WriteAllBytes(Path.Combine(DataDir, name), enc);
    }

    public static void DeleteState(string name)
    {
        try { File.Delete(Path.Combine(DataDir, name)); } catch { }
    }
}

public static class Password
{
    const int Iterations = 200_000;

    public static string Hash(string password)
    {
        if (string.IsNullOrEmpty(password)) return "";
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
        return $"{Iterations}:{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
    }

    public static bool Verify(string? password, string stored)
    {
        if (string.IsNullOrEmpty(stored)) return true;
        if (string.IsNullOrEmpty(password)) return false;
        var parts = stored.Split(':');
        if (parts.Length != 3 || !int.TryParse(parts[0], out var it)) return false;
        var salt = Convert.FromBase64String(parts[1]);
        var expected = Convert.FromBase64String(parts[2]);
        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, it, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
