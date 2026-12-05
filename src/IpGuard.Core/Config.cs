using System.Text.Json.Serialization;

namespace IpGuard.Core;

/// <summary>Что делать с приложением, если внешний IP не из списка разрешённых.</summary>
public enum WrongIpMode
{
    /// <summary>Не запускать приложение.</summary>
    Deny = 0,
    /// <summary>Запускать, но без доступа к сети.</summary>
    NoInternet = 1,
}

/// <summary>Что делать с уже запущенным приложением, если IP сменился на неразрешённый.</summary>
public enum ChangeAction
{
    /// <summary>Отключить приложению сеть (оно продолжает работать).</summary>
    BlockNetwork = 0,
    /// <summary>Закрыть приложение.</summary>
    Kill = 1,
}

public sealed class AppRule
{
    public string Path { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public WrongIpMode OnWrongIp { get; set; } = WrongIpMode.Deny;
    public ChangeAction OnChange { get; set; } = ChangeAction.BlockNetwork;
}

public sealed class GuardConfig
{
    /// <summary>Разрешённые внешние IP (точный адрес или CIDR, например 203.0.113.0/24).</summary>
    public List<string> AllowedIps { get; set; } = new();

    /// <summary>
    /// Адреса, которые возвращают внешний IP простым текстом. Запрос идёт ТОЛЬКО через VPN-адаптер,
    /// поэтому реальный IP им не виден. Лучше всего указать свой сервер.
    /// </summary>
    public List<string> CheckUrls { get; set; } = new() { "https://api.ipify.org", "https://ifconfig.me/ip" };

    /// <summary>Id (GUID) сетевого адаптера VPN. Сеть приложениям разрешается только через него.</summary>
    public string VpnAdapterId { get; set; } = "";

    /// <summary>Для отображения в окне настроек.</summary>
    public string VpnAdapterName { get; set; } = "";

    public int CheckIntervalSec { get; set; } = 60;

    public List<AppRule> Apps { get; set; } = new();

    /// <summary>PBKDF2-хэш пароля окна настроек; пусто — без пароля.</summary>
    [JsonInclude]
    public string PasswordHash { get; set; } = "";

    public IEnumerable<AppRule> ActiveApps =>
        Apps.Where(a => a.Enabled && !string.IsNullOrWhiteSpace(a.Path));
}

public static class PathUtil
{
    public static string Normalize(string path)
    {
        try { return System.IO.Path.GetFullPath(path.Trim().Trim('"')); }
        catch { return path.Trim().Trim('"'); }
    }

    public static bool Same(string a, string b) =>
        string.Equals(Normalize(a), Normalize(b), StringComparison.OrdinalIgnoreCase);
}
