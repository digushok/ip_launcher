using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using static IpGuard.Core.Native.WfpNative;

namespace IpGuard.Core;

/// <summary>
/// Сетевая часть защиты на Windows Filtering Platform.
///
/// Схема для каждого выбранного exe:
///  * ПОСТОЯННЫЙ фильтр BLOCK (переживает перезагрузку, действует ещё до старта службы и
///    даже если служба упала/остановлена) — приложению запрещена любая сеть;
///  * постоянный PERMIT для loopback (127.0.0.1/::1) — локальная связь внутри ПК;
///  * ДИНАМИЧЕСКИЙ PERMIT «только через VPN-адаптер» — добавляется службой, лишь когда
///    внешний IP проверен и разрешён. Динамические фильтры WFP удаляет сам, как только
///    закрывается сессия службы (падение, остановка) → снова всё заблокировано.
///
/// Так как разрешение привязано к интерфейсу VPN, трафик приложения физически не может
/// уйти через обычный адаптер (Wi-Fi/Ethernet) — даже в момент обрыва VPN, до того как
/// служба успела что-то заметить.
/// </summary>
public sealed unsafe class WfpManager : IDisposable
{
    public static readonly Guid ProviderKey = new("6b1f3a52-8d0e-4c8e-9a4e-2f8a7c1d9e01");
    public static readonly Guid SubLayerKey = new("6b1f3a52-8d0e-4c8e-9a4e-2f8a7c1d9e02");
    const string StateFile = "wfp-filters.json";

    static readonly Guid[] AllLayers =
    {
        LAYER_ALE_AUTH_CONNECT_V4, LAYER_ALE_AUTH_CONNECT_V6,
        LAYER_ALE_AUTH_RECV_ACCEPT_V4, LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    };

    IntPtr _static;   // сессия для постоянных объектов
    IntPtr _dynamic;  // динамическая сессия: её фильтры исчезают вместе со службой
    readonly List<ulong> _dynamicIds = new();
    readonly object _lock = new();

    public WfpManager()
    {
        Check(FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out _static), "FwpmEngineOpen0");
        var session = new FWPM_SESSION0 { flags = FWPM_SESSION_FLAG_DYNAMIC };
        Check(FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out _dynamic), "FwpmEngineOpen0(dynamic)");
        EnsureProviderAndSublayer();
    }

    void EnsureProviderAndSublayer()
    {
        using var name = new HString("IpGuard");
        var provider = new FWPM_PROVIDER0
        {
            providerKey = ProviderKey,
            displayData = new FWPM_DISPLAY_DATA0 { name = name.Ptr },
            flags = FWPM_PROVIDER_FLAG_PERSISTENT,
        };
        var r = FwpmProviderAdd0(_static, ref provider, IntPtr.Zero);
        if (r != 0 && r != FWP_E_ALREADY_EXISTS) Check(r, "FwpmProviderAdd0");

        var pk = Marshal.AllocHGlobal(sizeof(Guid));
        try
        {
            *(Guid*)pk = ProviderKey;
            var sub = new FWPM_SUBLAYER0
            {
                subLayerKey = SubLayerKey,
                displayData = new FWPM_DISPLAY_DATA0 { name = name.Ptr },
                flags = FWPM_SUBLAYER_FLAG_PERSISTENT,
                providerKey = pk,
                weight = 0x7FFF,
            };
            r = FwpmSubLayerAdd0(_static, ref sub, IntPtr.Zero);
            if (r != 0 && r != FWP_E_ALREADY_EXISTS) Check(r, "FwpmSubLayerAdd0");
        }
        finally { Marshal.FreeHGlobal(pk); }
    }

    /// <summary>
    /// Атомарно (в одной транзакции) заменяет постоянные блокирующие фильтры под текущий список приложений.
    /// </summary>
    public void ApplyPersistent(IEnumerable<string> exePaths)
    {
        lock (_lock)
        {
            var old = ConfigStore.LoadState<List<Guid>>(StateFile) ?? new List<Guid>();
            var added = new List<Guid>();
            Check(FwpmTransactionBegin0(_static, 0), "FwpmTransactionBegin0");
            try
            {
                foreach (var key in old)
                {
                    var k = key;
                    var r = FwpmFilterDeleteByKey0(_static, ref k);
                    if (r != 0 && r != FWP_E_FILTER_NOT_FOUND) Check(r, "FwpmFilterDeleteByKey0");
                }

                foreach (var path in exePaths.Select(PathUtil.Normalize).Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (!File.Exists(path)) continue;
                    using var appId = AppId.FromFile(path);
                    foreach (var layer in AllLayers)
                    {
                        var blockKey = StableKey(path, layer, "block");
                        var loopKey = StableKey(path, layer, "loopback");
                        // Если файл состояния потерян, фильтры с этими ключами могут уже существовать.
                        FwpmFilterDeleteByKey0(_static, ref blockKey);
                        FwpmFilterDeleteByKey0(_static, ref loopKey);

                        AddFilter(_static, blockKey, layer, FWP_ACTION_BLOCK, weight: 1, persistent: true,
                            appId, loopback: false, interfaceLuid: null);
                        added.Add(blockKey);

                        AddFilter(_static, loopKey, layer, FWP_ACTION_PERMIT, weight: 5, persistent: true,
                            appId, loopback: true, interfaceLuid: null);
                        added.Add(loopKey);
                    }
                }
                Check(FwpmTransactionCommit0(_static), "FwpmTransactionCommit0");
            }
            catch
            {
                FwpmTransactionAbort0(_static);
                throw;
            }
            ConfigStore.SaveState(StateFile, added);
        }
    }

    /// <summary>Разрешить приложениям сеть только через указанный интерфейс (VPN). null — закрыть всё.</summary>
    public void SetVpnPermit(IEnumerable<string> exePaths, ulong? vpnLuid)
    {
        lock (_lock)
        {
            Check(FwpmTransactionBegin0(_dynamic, 0), "FwpmTransactionBegin0(dyn)");
            try
            {
                foreach (var id in _dynamicIds)
                {
                    var r = FwpmFilterDeleteById0(_dynamic, id);
                    if (r != 0 && r != FWP_E_FILTER_NOT_FOUND) Check(r, "FwpmFilterDeleteById0");
                }
                var newIds = new List<ulong>();
                if (vpnLuid is ulong luid)
                {
                    foreach (var path in exePaths.Select(PathUtil.Normalize).Distinct(StringComparer.OrdinalIgnoreCase))
                    {
                        if (!File.Exists(path)) continue;
                        using var appId = AppId.FromFile(path);
                        foreach (var layer in AllLayers)
                            newIds.Add(AddFilter(_dynamic, Guid.NewGuid(), layer, FWP_ACTION_PERMIT, weight: 10,
                                persistent: false, appId, loopback: false, interfaceLuid: luid));
                    }
                }
                Check(FwpmTransactionCommit0(_dynamic), "FwpmTransactionCommit0(dyn)");
                _dynamicIds.Clear();
                _dynamicIds.AddRange(newIds);
            }
            catch
            {
                FwpmTransactionAbort0(_dynamic);
                throw;
            }
        }
    }

    /// <summary>Полное удаление всех объектов (для деинсталляции).</summary>
    public static void RemoveAll()
    {
        Check(FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out var h), "FwpmEngineOpen0");
        try
        {
            foreach (var key in ConfigStore.LoadState<List<Guid>>(StateFile) ?? new List<Guid>())
            {
                var k = key;
                FwpmFilterDeleteByKey0(h, ref k);
            }
            var s = SubLayerKey; FwpmSubLayerDeleteByKey0(h, ref s);
            var p = ProviderKey; FwpmProviderDeleteByKey0(h, ref p);
            ConfigStore.DeleteState(StateFile);
        }
        finally { FwpmEngineClose0(h); }
    }

    static ulong AddFilter(IntPtr engine, Guid key, Guid layer, uint action, byte weight, bool persistent,
        AppId appId, bool loopback, ulong? interfaceLuid)
    {
        int n = 1 + (loopback ? 1 : 0) + (interfaceLuid.HasValue ? 1 : 0);
        var conds = (FWPM_FILTER_CONDITION0*)Marshal.AllocHGlobal(sizeof(FWPM_FILTER_CONDITION0) * n);
        var luidPtr = (ulong*)Marshal.AllocHGlobal(sizeof(ulong));
        var pk = (Guid*)Marshal.AllocHGlobal(sizeof(Guid));
        using var name = new HString("IpGuard");
        try
        {
            *pk = ProviderKey;
            int i = 0;
            conds[i++] = new FWPM_FILTER_CONDITION0
            {
                fieldKey = CONDITION_ALE_APP_ID,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = (ulong)appId.Blob },
            };
            if (loopback)
                conds[i++] = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = CONDITION_FLAGS,
                    matchType = FWP_MATCH_FLAGS_ALL_SET,
                    conditionValue = new FWP_VALUE0 { type = FWP_UINT32, value = FWP_CONDITION_FLAG_IS_LOOPBACK },
                };
            if (interfaceLuid is ulong l)
            {
                *luidPtr = l;
                conds[i++] = new FWPM_FILTER_CONDITION0
                {
                    fieldKey = CONDITION_IP_LOCAL_INTERFACE,
                    matchType = FWP_MATCH_EQUAL,
                    conditionValue = new FWP_VALUE0 { type = FWP_UINT64, value = (ulong)luidPtr },
                };
            }

            var filter = new FWPM_FILTER0
            {
                filterKey = key,
                displayData = new FWPM_DISPLAY_DATA0 { name = name.Ptr },
                flags = persistent ? FWPM_FILTER_FLAG_PERSISTENT : 0,
                providerKey = (IntPtr)pk,
                layerKey = layer,
                subLayerKey = SubLayerKey,
                weight = new FWP_VALUE0 { type = FWP_UINT8, value = weight },
                numFilterConditions = (uint)n,
                filterCondition = (IntPtr)conds,
                action = new FWPM_ACTION0 { type = action },
            };
            Check(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out var id), "FwpmFilterAdd0");
            return id;
        }
        finally
        {
            Marshal.FreeHGlobal((IntPtr)conds);
            Marshal.FreeHGlobal((IntPtr)luidPtr);
            Marshal.FreeHGlobal((IntPtr)pk);
        }
    }

    static Guid StableKey(string path, Guid layer, string kind)
    {
        var bytes = MD5.HashData(Encoding.UTF8.GetBytes($"IpGuard|{path.ToLowerInvariant()}|{layer}|{kind}"));
        return new Guid(bytes);
    }

    static void Check(uint r, string what)
    {
        if (r != 0) throw new InvalidOperationException($"{what} failed: 0x{r:X8}");
    }

    public static ulong? LuidFromAdapterId(string adapterId)
    {
        if (!Guid.TryParse(adapterId, out var g)) return null;
        return ConvertInterfaceGuidToLuid(ref g, out var luid) == 0 ? luid : null;
    }

    public void Dispose()
    {
        if (_dynamic != IntPtr.Zero) { FwpmEngineClose0(_dynamic); _dynamic = IntPtr.Zero; }
        if (_static != IntPtr.Zero) { FwpmEngineClose0(_static); _static = IntPtr.Zero; }
    }

    sealed class AppId : IDisposable
    {
        public IntPtr Blob;
        public static AppId FromFile(string path)
        {
            var r = FwpmGetAppIdFromFileName0(path, out var blob);
            if (r != 0) throw new InvalidOperationException($"FwpmGetAppIdFromFileName0({path}) failed: 0x{r:X8}");
            return new AppId { Blob = blob };
        }
        public void Dispose()
        {
            if (Blob != IntPtr.Zero) FwpmFreeMemory0(ref Blob);
        }
    }

    sealed class HString : IDisposable
    {
        public IntPtr Ptr { get; }
        public HString(string s) => Ptr = Marshal.StringToHGlobalUni(s);
        public void Dispose() => Marshal.FreeHGlobal(Ptr);
    }
}
