using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace IpGuard.Core;

/// <summary>
/// Обмен со службой через именованные каналы: один JSON-запрос в строку, один JSON-ответ.
/// Query-канал доступен любому вошедшему пользователю (только вопрос «можно ли запускать»),
/// Admin-канал — только администраторам и SYSTEM.
/// </summary>
public static class Protocol
{
    public const string QueryPipe = "IpGuard.Query";
    public const string AdminPipe = "IpGuard.Admin";

    public const string DecisionAllow = "allow";
    public const string DecisionDeny = "deny";
}

public sealed class Request
{
    public string Cmd { get; set; } = "";
    public string? Path { get; set; }
    public string? Password { get; set; }
    public string? NewPassword { get; set; }
    public GuardConfig? Config { get; set; }
}

public sealed class StatusInfo
{
    public bool Allowed { get; set; }
    public bool VpnUp { get; set; }
    public string? ExternalIp { get; set; }
    public string? Reason { get; set; }
    public DateTime? LastCheckUtc { get; set; }
    public string? LastError { get; set; }
}

public sealed class Response
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public string? Decision { get; set; }
    public StatusInfo? Status { get; set; }
    public GuardConfig? Config { get; set; }
}

public static class PipeClient
{
    public static async Task<Response> SendAsync(string pipe, Request req, int timeoutMs = 3000)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        using var client = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(cts.Token).ConfigureAwait(false);
        await WriteLineAsync(client, req, cts.Token).ConfigureAwait(false);
        var line = await ReadLineAsync(client, cts.Token).ConfigureAwait(false)
                   ?? throw new IOException("empty response");
        return JsonSerializer.Deserialize<Response>(line, ConfigStore.Json) ?? throw new IOException("bad response");
    }

    public static async Task WriteLineAsync<T>(Stream s, T obj, CancellationToken ct)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(obj, ConfigStore.Json);
        await s.WriteAsync(bytes, ct).ConfigureAwait(false);
        await s.WriteAsync(new byte[] { (byte)'\n' }, ct).ConfigureAwait(false);
        await s.FlushAsync(ct).ConfigureAwait(false);
    }

    public static async Task<string?> ReadLineAsync(Stream s, CancellationToken ct, int maxBytes = 4 * 1024 * 1024)
    {
        var buf = new MemoryStream();
        var one = new byte[4096];
        while (true)
        {
            int n = await s.ReadAsync(one, ct).ConfigureAwait(false);
            if (n == 0) break;
            int nl = Array.IndexOf(one, (byte)'\n', 0, n);
            if (nl >= 0) { buf.Write(one, 0, nl); break; }
            buf.Write(one, 0, n);
            if (buf.Length > maxBytes) throw new IOException("message too large");
        }
        return buf.Length == 0 ? null : Encoding.UTF8.GetString(buf.ToArray());
    }
}
