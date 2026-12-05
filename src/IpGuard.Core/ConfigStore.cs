using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace IpGuard.Core;

/// <summary>
/// Хранение настроек: %ProgramData%\IpGuard, доступ только SYSTEM и администраторам,
/// содержимое зашифровано DPAPI ключом учётной записи службы (LocalSystem) с дополнительной энтропией:
/// расшифровать может только SYSTEM, даже администратору для этого нужно сначала стать SYSTEM.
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

    /// <summary>
    /// Загрузить настройки. null — файл есть, но не читается (повреждён или чужой ключ):
    /// служба тогда НЕ снимает действующие запреты.
    /// </summary>
    public static GuardConfig? TryLoad(out string? error)
    {
        error = null;
        try
        {
            if (!File.Exists(ConfigPath)) return new GuardConfig();
            var plain = Unprotect(File.ReadAllBytes(ConfigPath));
            return JsonSerializer.Deserialize<GuardConfig>(plain, Json) ?? throw new InvalidDataException("empty");
        }
        catch (Exception e)
        {
            error = "не удалось прочитать настройки: " + e.Message;
            return null;
        }
    }

    public static void Save(GuardConfig cfg)
    {
        EnsureDataDir();
        var enc = Protect(JsonSerializer.SerializeToUtf8Bytes(cfg, Json));
        var tmp = ConfigPath + ".tmp";
        File.WriteAllBytes(tmp, enc);
        File.Move(tmp, ConfigPath, overwrite: true);
    }

#if WINE_TEST
    // Только для тестовой сборки под Wine (там нет DPAPI). В релиз не попадает.
    static byte[] Protect(byte[] d) => d;
    static byte[] Unprotect(byte[] d) => d;
#else
    static byte[] Protect(byte[] d) => ProtectedData.Protect(d, Entropy, DataProtectionScope.CurrentUser);
    static byte[] Unprotect(byte[] d) => ProtectedData.Unprotect(d, Entropy, DataProtectionScope.CurrentUser);
#endif

    // Служебное состояние (ключи WFP-фильтров — только GUID, ничего личного) хранится открыто,
    // чтобы деинсталлятор, запущенный от администратора, мог снять фильтры.
    public static T? LoadState<T>(string name)
    {
        try
        {
            var p = Path.Combine(DataDir, name);
            if (!File.Exists(p)) return default;
            return JsonSerializer.Deserialize<T>(File.ReadAllBytes(p), Json);
        }
        catch { return default; }
    }

    public static void SaveState<T>(string name, T value)
    {
        EnsureDataDir();
        File.WriteAllBytes(Path.Combine(DataDir, name), JsonSerializer.SerializeToUtf8Bytes(value, Json));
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
