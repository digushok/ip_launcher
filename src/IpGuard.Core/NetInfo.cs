using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace IpGuard.Core;

public sealed record AdapterInfo(string Id, string Name, string Description, bool Up);

public static class NetInfo
{
    // Опрос адаптеров может бросить исключение (сбой драйвера, урезанная среда) —
    // в этом случае считаем, что адаптеров нет: сеть приложениям остаётся закрытой.
    static NetworkInterface[] All()
    {
        try { return NetworkInterface.GetAllNetworkInterfaces(); }
        catch { return Array.Empty<NetworkInterface>(); }
    }

    public static List<AdapterInfo> ListAdapters() =>
        All().Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
             .Select(n => new AdapterInfo(n.Id, n.Name, n.Description, n.OperationalStatus == OperationalStatus.Up))
             .ToList();

    public static NetworkInterface? FindUp(string adapterId) =>
        All().FirstOrDefault(n =>
            string.Equals(n.Id, adapterId, StringComparison.OrdinalIgnoreCase) &&
            n.OperationalStatus == OperationalStatus.Up);

    public static bool IpAllowed(string ip, IEnumerable<string> allowed)
    {
        if (!IPAddress.TryParse(ip, out var addr)) return false;
        foreach (var raw in allowed)
        {
            var entry = raw.Trim();
            if (entry.Length == 0) continue;
            if (entry.Contains('/'))
            {
                if (IPNetwork.TryParse(entry, out var net) && net.Contains(addr)) return true;
            }
            else if (IPAddress.TryParse(entry, out var a) && a.Equals(addr)) return true;
        }
        return false;
    }
}

public sealed record CheckResult(bool Allowed, bool VpnUp, string? ExternalIp, string Reason);

/// <summary>
/// Проверка внешнего IP. Запрос принудительно отправляется через VPN-адаптер
/// (сокет привязан к адресу и индексу интерфейса VPN), поэтому, если VPN нет или он
/// не маршрутизирует трафик, запрос просто не уйдёт — реальный IP сервису проверки не раскрывается.
/// </summary>
public static class IpChecker
{
    public static async Task<CheckResult> CheckAsync(GuardConfig cfg, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(cfg.VpnAdapterId))
            return new(false, false, null, "VPN-адаптер не выбран");
        if (cfg.AllowedIps.Count == 0)
            return new(false, false, null, "список разрешённых IP пуст");

        var nic = NetInfo.FindUp(cfg.VpnAdapterId);
        if (nic is null) return new(false, false, null, "VPN-адаптер не подключён");

        var props = nic.GetIPProperties();
        var local4 = props.UnicastAddresses.Select(u => u.Address)
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
        var index4 = props.GetIPv4Properties()?.Index;
        if (local4 is null || index4 is null) return new(false, true, null, "у VPN-адаптера нет IPv4-адреса");

        var urls = cfg.CheckUrls.Where(u => !string.IsNullOrWhiteSpace(u)).ToList();
        if (urls.Count == 0) return new(false, true, null, "не заданы адреса проверки IP");

        string? seen = null;
        foreach (var url in urls)
        {
            string ip;
            try { ip = await FetchIpAsync(url.Trim(), local4, index4.Value, ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { continue; }

            if (!NetInfo.IpAllowed(ip, cfg.AllowedIps))
                return new(false, true, ip, $"внешний IP {ip} не в списке разрешённых");
            seen = ip;
        }
        return seen is null
            ? new(false, true, null, "ни один адрес проверки не ответил через VPN")
            : new(true, true, seen, "OK");
    }

    static async Task<string> FetchIpAsync(string url, IPAddress local, int ifIndex, CancellationToken ct)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = async (ctx, token) =>
            {
                var addrs = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, AddressFamily.InterNetwork, token);
                var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    // IP_UNICAST_IF (31): индекс интерфейса в сетевом порядке байт.
                    s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(ifIndex));
                    s.Bind(new IPEndPoint(local, 0));
                    await s.ConnectAsync(addrs, ctx.DnsEndPoint.Port, token);
                    return new NetworkStream(s, ownsSocket: true);
                }
                catch { s.Dispose(); throw; }
            },
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("curl/8.0");
        var text = (await http.GetStringAsync(url, ct)).Trim();
        if (!IPAddress.TryParse(text, out var addr)) throw new FormatException("not an IP");
        return addr.ToString();
    }
}
