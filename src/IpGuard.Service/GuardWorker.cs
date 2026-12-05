using System.Diagnostics;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using IpGuard.Core;

namespace IpGuard.Service;

public sealed class GuardState
{
    public readonly object Lock = new();
    public GuardConfig Config = new();
    public StatusInfo Status = new() { Reason = "проверка ещё не выполнялась" };
    /// <summary>Момент, когда IP стал неразрешённым (null — первая проверка ещё не прошла или IP в порядке).</summary>
    public DateTime? BadSinceUtc;
    public bool FirstCheckDone;
    /// <summary>
    /// Аварийный режим: сетевой фильтр (WFP) недоступен, значит отключить приложению интернет нечем.
    /// Тогда выбранные приложения не запускаются вовсе, а запущенные закрываются.
    /// </summary>
    public bool Degraded = true;
}

public sealed class GuardWorker : BackgroundService
{
    readonly GuardState _s;
    WfpManager? _wfp;
    readonly SemaphoreSlim _evalLock = new(1, 1);
    readonly SemaphoreSlim _wake = new(0, int.MaxValue);
    TaskCompletionSource _firstCheck = new(TaskCreationOptions.RunContinuationsAsynchronously);
    string _vpnSignature = "";
    volatile bool _revokeRequested;

    static string LauncherPath => Path.Combine(AppContext.BaseDirectory, "IpGuard.Launcher.exe");

    public GuardWorker(GuardState s) => _s = s;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        ConfigStore.EnsureDataDir();
        var loaded = ConfigStore.TryLoad(out var loadError);
        if (loaded is not null)
        {
            _s.Config = loaded;
            ApplyConfig(loaded);
        }
        else
        {
            // Настройки не прочитались: действующие IFEO и постоянные WFP-запреты не трогаем,
            // разрешения не выдаём. Окно настроек покажет ошибку; новое сохранение всё исправит.
            _ifeoError = loadError;
            _configBroken = true;
        }

        try
        {
            NetworkChange.NetworkAddressChanged += (_, _) => OnNetworkChanged();
            NetworkChange.NetworkAvailabilityChanged += (_, _) => OnNetworkChanged();
        }
        catch { /* без уведомлений остаётся периодическая проверка */ }

        _ = Task.Run(() => PipeLoop(Protocol.QueryPipe, admin: false, ct), ct);
        _ = Task.Run(() => PipeLoop(Protocol.AdminPipe, admin: true, ct), ct);
        _ = Task.Run(() => EnforceLoop(ct), ct);

        while (!ct.IsCancellationRequested)
        {
            await EvaluateAsync(ct);
            int interval = Math.Clamp(_s.Config.CheckIntervalSec, 10, 3600);
            try { await _wake.WaitAsync(TimeSpan.FromSeconds(interval), ct); }
            catch (OperationCanceledException) { break; }
            await Task.Delay(1000, ct).ContinueWith(_ => { }); // склеить пачку сетевых событий
            while (_wake.CurrentCount > 0) _wake.Wait(0);
        }
    }

    public override async Task StopAsync(CancellationToken ct)
    {
        await base.StopAsync(ct);
        _wfp?.Dispose(); // динамические разрешения исчезают → приложения снова без сети
    }

    string? _ifeoError;
    string? _wfpError;
    bool _configBroken;

    void ApplyConfig(GuardConfig cfg)
    {
        var paths = cfg.ActiveApps.Select(a => PathUtil.Normalize(a.Path)).ToList();
        try { Ifeo.Apply(paths, LauncherPath); _ifeoError = null; }
        catch (Exception e) { _ifeoError = "перехват запуска: " + e.Message; }
        ApplyWfp(paths);
        _vpnSignature = "";
    }

    /// <summary>Поставить блокирующие фильтры. При неудаче — аварийный режим (см. GuardState.Degraded).</summary>
    bool ApplyWfp(List<string> paths)
    {
        try
        {
            _wfp ??= new WfpManager();
            _wfp.ApplyPersistent(paths);
            _wfp.SetVpnPermit(paths, null);
            _wfpError = null;
            lock (_s.Lock) _s.Degraded = false;
            return true;
        }
        catch (Exception e)
        {
            _wfpError = "сетевой фильтр (WFP) недоступен: " + e.Message;
            lock (_s.Lock) _s.Degraded = true;
            try { _wfp?.Dispose(); } catch { }
            _wfp = null;
            return false;
        }
    }

    void OnNetworkChanged()
    {
        try { OnNetworkChangedCore(); } catch { _revokeRequested = true; _wake.Release(); }
    }

    void OnNetworkChangedCore()
    {
        // Если изменился сам VPN-адаптер (пропал, сменил адрес) — сразу снять разрешение,
        // не дожидаясь проверки. Привязка к интерфейсу и так не пускает трафик мимо VPN,
        // это дополнительная страховка для правила «только с выбранным IP».
        string id;
        lock (_s.Lock) id = _s.Config.VpnAdapterId;
        if (VpnSignature(id) != _vpnSignature) _revokeRequested = true;
        _wake.Release();
    }

    static string VpnSignature(string adapterId)
    {
        try
        {
            var nic = string.IsNullOrEmpty(adapterId) ? null : NetInfo.FindUp(adapterId);
            if (nic is null) return "down";
            var addrs = nic.GetIPProperties().UnicastAddresses.Select(u => u.Address.ToString()).OrderBy(x => x);
            return "up|" + string.Join(",", addrs);
        }
        catch { return "error"; }
    }

    async Task EvaluateAsync(CancellationToken ct)
    {
        await _evalLock.WaitAsync(ct);
        try
        {
            GuardConfig cfg;
            lock (_s.Lock) cfg = _s.Config;
            var paths = cfg.ActiveApps.Select(a => PathUtil.Normalize(a.Path)).ToList();

            bool degraded;
            lock (_s.Lock) degraded = _s.Degraded;
            if (_configBroken || (degraded && !ApplyWfp(paths)))
            {
                lock (_s.Lock)
                {
                    _s.Status = new StatusInfo
                    {
                        Allowed = false,
                        Reason = "аварийный режим: выбранные приложения не запускаются",
                        LastCheckUtc = DateTime.UtcNow,
                        LastError = _configBroken ? _ifeoError : _wfpError,
                    };
                    _s.BadSinceUtc ??= DateTime.UtcNow;
                    _s.FirstCheckDone = true;
                }
                _firstCheck.TrySetResult();
                Enforce();
                return;
            }

            if (_revokeRequested)
            {
                _revokeRequested = false;
                TrySetPermit(paths, null);
            }

            CheckResult result;
            try { result = await IpChecker.CheckAsync(cfg, ct); }
            catch (Exception e) when (e is not OperationCanceledException) { result = new(false, false, null, "ошибка проверки: " + e.Message); }

            ulong? luid = result.Allowed ? WfpManager.LuidFromAdapterId(cfg.VpnAdapterId) : null;
            bool allowed = result.Allowed && luid is not null;
            string? error = TrySetPermit(paths, allowed ? luid : null);
            if (error is not null) allowed = false;

            _vpnSignature = VpnSignature(cfg.VpnAdapterId);
            lock (_s.Lock)
            {
                bool wasAllowed = _s.Status.Allowed;
                _s.Status = new StatusInfo
                {
                    Allowed = allowed,
                    VpnUp = result.VpnUp,
                    ExternalIp = result.ExternalIp,
                    Reason = allowed ? "OK" : result.Reason,
                    LastCheckUtc = DateTime.UtcNow,
                    LastError = error ?? _ifeoError,
                };
                if (allowed) _s.BadSinceUtc = null;
                else if (wasAllowed || !_s.FirstCheckDone) _s.BadSinceUtc ??= DateTime.UtcNow;
                _s.FirstCheckDone = true;
            }
            _firstCheck.TrySetResult();
            if (!allowed) Enforce();
        }
        finally { _evalLock.Release(); }
    }

    string? TrySetPermit(List<string> paths, ulong? luid)
    {
        if (_wfp is null) return _wfpError ?? "WFP not initialized";
        try { _wfp.SetVpnPermit(paths, luid); return null; }
        catch (Exception e) { return e.Message; }
    }

    // ---------- Контроль процессов ----------

    async Task EnforceLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(1500, ct); } catch { break; }
            bool bad;
            lock (_s.Lock) bad = _s.FirstCheckDone && !_s.Status.Allowed;
            if (bad) Enforce();
        }
    }

    /// <summary>
    /// IP неразрешённый:
    ///  * процессы, запущенные ДО смены IP, с действием «Закрыть» — закрываются;
    ///  * процессы с режимом «Не запускать», появившиеся ПОСЛЕ смены IP (обход перехватчика) — закрываются.
    /// Сеть им в любом случае уже закрыта фильтрами WFP.
    /// </summary>
    void Enforce()
    {
        Dictionary<string, AppRule> rules;
        DateTime? badSince;
        bool degraded;
        lock (_s.Lock)
        {
            degraded = _s.Degraded;
            if (!degraded && (_s.Status.Allowed || _s.BadSinceUtc is null)) return;
            badSince = _s.BadSinceUtc;
            rules = new(StringComparer.OrdinalIgnoreCase);
            foreach (var r in _s.Config.ActiveApps) rules[PathUtil.Normalize(r.Path)] = r;
        }
        if (rules.Count == 0) return;

        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                try
                {
                    var path = ProcessPath(p.Id);
                    if (path is null || !rules.TryGetValue(path, out var rule)) continue;
                    var started = p.StartTime.ToUniversalTime();
                    bool kill = degraded || (started < badSince
                        ? rule.OnChange == ChangeAction.Kill
                        : rule.OnWrongIp == WrongIpMode.Deny);
                    if (kill) p.Kill(entireProcessTree: true);
                }
                catch { /* процесс завершился или недоступен */ }
            }
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageName(IntPtr h, uint flags, StringBuilder buf, ref int size);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    static string? ProcessPath(int pid)
    {
        var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally { CloseHandle(h); }
    }

    // ---------- Каналы связи ----------

    async Task PipeLoop(string name, bool admin, CancellationToken ct)
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        if (!admin)
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));

        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream server;
            try
            {
                server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous, 0, 0, sec);
                await server.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException) { break; }
            catch { await Task.Delay(1000, ct).ContinueWith(_ => { }); continue; }

            _ = Task.Run(async () =>
            {
                using (server)
                {
                    try
                    {
                        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        timeout.CancelAfter(TimeSpan.FromSeconds(30));
                        var line = await PipeClient.ReadLineAsync(server, timeout.Token);
                        var req = line is null ? null : JsonSerializer.Deserialize<Request>(line, ConfigStore.Json);
                        Response resp;
                        try { resp = req is null ? new Response { Error = "bad request" } : await HandleAsync(req, admin, timeout.Token); }
                        catch (Exception e) { resp = new Response { Error = e.GetType().Name + ": " + e.Message }; }
                        await PipeClient.WriteLineAsync(server, resp, timeout.Token);
                    }
                    catch { }
                }
            }, ct);
        }
    }

    async Task<Response> HandleAsync(Request req, bool admin, CancellationToken ct)
    {
        switch (req.Cmd)
        {
            case "check":
                return new Response { Ok = true, Decision = await DecideAsync(req.Path ?? "", ct) };
        }

        if (!admin) return new Response { Error = "forbidden" };

        string hash;
        lock (_s.Lock) hash = _s.Config.PasswordHash;
        if (!Password.Verify(req.Password, hash))
        {
            await Task.Delay(1500, ct);
            return new Response { Error = "auth" };
        }

        switch (req.Cmd)
        {
            case "status":
                lock (_s.Lock) return new Response { Ok = true, Status = _s.Status };

            case "getConfig":
                lock (_s.Lock)
                {
                    var copy = JsonSerializer.Deserialize<GuardConfig>(JsonSerializer.Serialize(_s.Config, ConfigStore.Json), ConfigStore.Json)!;
                    copy.PasswordHash = "";
                    return new Response { Ok = true, Config = copy, Status = _s.Status };
                }

            case "setConfig":
                if (req.Config is null) return new Response { Error = "no config" };
                var cfg = req.Config;
                cfg.Apps = cfg.Apps.Where(a => !string.IsNullOrWhiteSpace(a.Path))
                                   .Select(a => { a.Path = PathUtil.Normalize(a.Path); return a; }).ToList();
                cfg.PasswordHash = req.NewPassword is null ? hash : Password.Hash(req.NewPassword);
                await _evalLock.WaitAsync(ct);
                try
                {
                    ConfigStore.Save(cfg);
                    lock (_s.Lock) _s.Config = cfg;
                    _configBroken = false;
                    ApplyConfig(cfg);
                }
                catch (Exception e) { return new Response { Error = e.Message }; }
                finally { _evalLock.Release(); }
                await EvaluateAsync(ct);
                lock (_s.Lock) return new Response { Ok = true, Status = _s.Status };

            case "recheck":
                await EvaluateAsync(ct);
                lock (_s.Lock) return new Response { Ok = true, Status = _s.Status };
        }
        return new Response { Error = "unknown command" };
    }

    async Task<string> DecideAsync(string path, CancellationToken ct)
    {
        // Пока не прошла первая проверка (например, сразу после загрузки) — подождать её.
        try { await _firstCheck.Task.WaitAsync(TimeSpan.FromSeconds(20), ct); } catch { }

        var norm = PathUtil.Normalize(path);
        lock (_s.Lock)
        {
            var rule = _s.Config.ActiveApps.FirstOrDefault(a => PathUtil.Same(a.Path, norm));
            if (rule is null) return Protocol.DecisionAllow; // не наше приложение
            if (_s.Degraded) return Protocol.DecisionDeny;   // сеть закрыть нечем — не запускаем
            if (_s.Status.Allowed) return Protocol.DecisionAllow;
            // IP не тот: «без интернета» — запускаем (сеть закрыта WFP), иначе не запускаем.
            return rule.OnWrongIp == WrongIpMode.NoInternet ? Protocol.DecisionAllow : Protocol.DecisionDeny;
        }
    }
}
