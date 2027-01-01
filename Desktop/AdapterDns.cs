using Microsoft.Win32;
using System;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

namespace YinSi;

// Configured values only. Null means automatic (DHCP/router discovery). Never
// persist the current lease as a list of static addresses.
internal sealed record AdapterSnapshot(Guid Id, string? V4, string? V6);

internal static class AdapterDns
{
    const string Local4 = "127.0.0.1", Local6 = "::1";
    const string SettingsChanged = "网卡或 DNS 设置已变化，请重新检测后再开启。";
    const string RestoreFailed = "原网卡的 DNS 还没有完全恢复。请保留本地服务，重新连接原网卡后点「恢复原网络」。";
    const string Policy = "检测到自定义 DNS、加密模板或组织解析规则。为保护现有配置，未接管此网络。";

    // Serializable snapshots are trusted only when loaded from protected
    // storage. Recheck the contents and live state before every write.
    internal static AdapterSnapshot Capture() => Capture(new WindowsDns());
    internal static void Apply(AdapterSnapshot saved) => Apply(saved, new WindowsDns());
    internal static void Restore(AdapterSnapshot saved) => Restore(saved, new WindowsDns());
    internal static bool Matches(AdapterSnapshot saved) => Matches(saved, new WindowsDns());

    internal interface IAdapter
    {
        (Guid Id, IPAddress[] Effective) Single();
        bool EffectiveRelay(Guid id);
        string? Read(Guid id, bool ipv6, bool checkOverrides);
        void Write(Guid id, bool ipv6, string? addresses);
    }

    static string? Normalize(string? addresses, bool ipv6, bool original = false)
    {
        if (string.IsNullOrWhiteSpace(addresses)) return null;
        var list = addresses.Split(new[] { ',', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        if (list.Length == 0) throw new InvalidOperationException(Policy);
        for (int i = 0; i < list.Length; i++)
        {
            if (!IPAddress.TryParse(list[i], out var ip) ||
                ip.AddressFamily != (ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork))
                throw new InvalidOperationException(Policy);
            if (original && IPAddress.IsLoopback(ip))
                throw new InvalidOperationException("此网卡已使用本机 DNS 服务，请先确认原来的配置。");
            list[i] = ip.ToString();
        }
        return string.Join(',', list);
    }

    static void Validate(AdapterSnapshot saved)
    {
        if (saved.Id == Guid.Empty || Normalize(saved.V4, false, true) != saved.V4 ||
            Normalize(saved.V6, true, true) != saved.V6)
            throw new InvalidOperationException("原网络配置备份无效，未改动 DNS。");
    }

    internal static AdapterSnapshot Capture(IAdapter backend)
    {
        var (id, effective) = backend.Single();
        if (effective.Any(IPAddress.IsLoopback))
            throw new InvalidOperationException("检测到已有的本机 DNS 服务。请先检查或恢复原网络。");
        var saved = new AdapterSnapshot(id,
            Normalize(backend.Read(id, false, true), false, true),
            Normalize(backend.Read(id, true, true), true, true));
        Validate(saved);
        return saved;
    }

    internal static bool Matches(AdapterSnapshot saved, IAdapter backend)
    {
        try
        {
            Validate(saved);
            var (id, effective) = backend.Single();
            return id == saved.Id && effective.Length > 0 &&
                   effective.All(ip => ip.Equals(IPAddress.Loopback) || ip.Equals(IPAddress.IPv6Loopback)) &&
                   Normalize(backend.Read(id, false, true), false) == Local4 &&
                   Normalize(backend.Read(id, true, true), true) == Local6;
        }
        catch { return false; }
    }

    internal static void Apply(AdapterSnapshot saved, IAdapter backend)
    {
        Validate(saved);
        if (Capture(backend) != saved) throw new InvalidOperationException(SettingsChanged);
        try
        {
            foreach (bool ipv6 in new[] { false, true })
            {
                if (Normalize(backend.Read(saved.Id, ipv6, true), ipv6) != (ipv6 ? saved.V6 : saved.V4))
                    throw new InvalidOperationException(SettingsChanged);
                backend.Write(saved.Id, ipv6, ipv6 ? Local6 : Local4);
            }
            // IP Helper can take a short time to refresh the effective list.
            for (int i = 0; i < 20; i++)
            {
                if (Matches(saved, backend)) return;
                Thread.Sleep(100);
            }
            throw new InvalidOperationException("Windows 未能确认本机 DNS 已生效，已尝试退回原配置。");
        }
        catch
        {
            Restore(saved, backend);
            throw;
        }
    }

    internal static void Restore(AdapterSnapshot saved, IAdapter backend)
    {
        Validate(saved);
        // No active-interface selection here: the original NIC can be offline
        // or another NIC can now be active. Preserve independent replacements.
        foreach (bool ipv6 in new[] { true, false })
        {
            try
            {
                if (Normalize(backend.Read(saved.Id, ipv6, false), ipv6) == (ipv6 ? Local6 : Local4))
                    backend.Write(saved.Id, ipv6, ipv6 ? saved.V6 : saved.V4);
            }
            catch { /* Still attempt the other family. Verify both below. */ }
        }
        // Verify configured addresses even for a disconnected adapter. On a
        // connected one, wait for the effective server list to refresh before
        // letting the caller stop the relay and discard its recovery journal.
        try
        {
            foreach (bool ipv6 in new[] { false, true })
            {
                var entries = Normalize(backend.Read(saved.Id, ipv6, false), ipv6);
                if (entries?.Split(',').Contains(ipv6 ? Local6 : Local4) == true)
                    throw new InvalidOperationException(RestoreFailed);
            }
            for (int i = 0; i < 20; i++)
            {
                if (!backend.EffectiveRelay(saved.Id)) return;
                Thread.Sleep(100);
            }
        }
        catch (Exception e) { throw new InvalidOperationException(RestoreFailed, e); }
        throw new InvalidOperationException(RestoreFailed);
    }

    sealed class WindowsDns : IAdapter
    {
        const string Services = @"SYSTEM\CurrentControlSet\Services\";
        const string DnsCache = Services + @"Dnscache\Parameters\";
        const string NicClass = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

        static bool Physical(Guid id)
        {
            using var devices = Registry.LocalMachine.OpenSubKey(NicClass);
            if (devices == null) return false;
            foreach (string sub in devices.GetSubKeyNames())
            {
                if (sub.Length != 4 || !sub.All(char.IsAsciiDigit)) continue;
                using var device = devices.OpenSubKey(sub);
                if (Guid.TryParse(device?.GetValue("NetCfgInstanceId") as string, out var other) && other == id)
                {
                    // NCF_PHYSICAL, excluding NCF_VIRTUAL and NCF_SOFTWARE_ENUMERATED
                    return device!.GetValue("Characteristics") is int flags && (flags & 7) == 4;
                }
            }
            return false;
        }

        static bool AnyEntries(string path)
        {
            using var key = Registry.LocalMachine.OpenSubKey(path);
            return key != null && (key.SubKeyCount > 0 || key.ValueCount > 0);
        }

        public bool EffectiveRelay(Guid id) => NetworkInterface.GetAllNetworkInterfaces()
            .Any(n => n.OperationalStatus == OperationalStatus.Up && Guid.TryParse(n.Id, out var key) &&
                      key == id && n.GetIPProperties().DnsAddresses.Any(ip =>
                          ip.Equals(IPAddress.Loopback) || ip.Equals(IPAddress.IPv6Loopback)));

        public (Guid, IPAddress[]) Single()
        {
            try
            {
                var active = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                                n.NetworkInterfaceType != NetworkInterfaceType.Loopback).ToArray();
                if (active.Length == 0) throw new InvalidOperationException("请先连接 Wi-Fi 或有线网络。");
                if (active.Length != 1 ||
                    active[0].NetworkInterfaceType is not (NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.Ethernet) ||
                    !Guid.TryParse(active[0].Id, out var id) || !Physical(id))
                    throw new InvalidOperationException("请只保留一条 Wi-Fi 或有线连接，断开 VPN 和其他活动网卡后重试。");

                var nic = active[0];
                var properties = nic.GetIPProperties();
                if (!nic.Supports(NetworkInterfaceComponent.IPv4) ||
                    !nic.Supports(NetworkInterfaceComponent.IPv6) ||
                    !properties.GatewayAddresses.Any(x => x.Address.AddressFamily == AddressFamily.InterNetwork))
                    throw new InvalidOperationException("当前需要支持 IPv4 和 IPv6、可通过 IPv4 上网的网卡。");
                string specific = Services + $@"Dnscache\InterfaceSpecificParameters\{id:B}\";
                if (AnyEntries(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient") ||
                    AnyEntries(DnsCache + "DnsPolicyConfig") ||
                    AnyEntries(DnsCache + @"DohWellKnownServers\" + Local4) ||
                    AnyEntries(DnsCache + @"DohWellKnownServers\" + Local6))
                    throw new InvalidOperationException(Policy);
                foreach (string path in new[] { "DohInterfaceSettings", "DohProfileSettings" })
                    foreach (string family in new[] { "Doh", "Doh6" })
                        if (AnyEntries(specific + path + "\\" + family))
                            throw new InvalidOperationException(Policy);

                return (id, properties.DnsAddresses.ToArray());
            }
            catch (InvalidOperationException) { throw; }
            catch (Exception ex) { throw new InvalidOperationException("无法核实 Windows 网卡和 DNS 策略，未切换网络。", ex); }
        }

        // Windows SDK netioapi.h DNS_INTERFACE_SETTINGS3. On write, flag 1 addresses
        // the IPv6 store. The only mutable field is DNS_SETTING_NAMESERVER.
        [StructLayout(LayoutKind.Sequential)]
        struct Settings
        {
            public uint Version;
            public ulong Flags;
            public IntPtr Domain, NameServer, SearchList;
            public uint RegistrationEnabled, RegisterAdapterName, EnableLLMNR, QueryAdapterName;
            public IntPtr ProfileNameServer;
            public uint DisableUnconstrainedQueries;
            public IntPtr SupplementalSearchList;
            public uint ServerCount;
            public IntPtr ServerProperties;
            public uint ProfileCount;
            public IntPtr ProfileProperties;
        }

        [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint GetInterfaceDnsSettings(Guid id, ref Settings settings);
        [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern void FreeInterfaceDnsSettings(ref Settings settings);
#if !ADAPTER_READONLY
        [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint SetInterfaceDnsSettings(Guid id, ref Settings settings);
#endif

        public string? Read(Guid id, bool ipv6, bool checkOverrides)
        {
            // GetInterfaceDnsSettings only documents Flags=0 (IPv4).
            // Read static IPv6 and restoration values from their own stores.
            // Never turn a DHCP lease into a permanent override.
            var protocol = ipv6 ? "Tcpip6" : "Tcpip";
            using var key = Registry.LocalMachine.OpenSubKey(
                Services + protocol + $@"\Parameters\Interfaces\{id:B}");
            if (key == null) throw new InvalidOperationException(SettingsChanged);
            var stored=key.GetValue("NameServer");
            if(stored!=null && stored is not string)throw new InvalidOperationException(Policy);
            string? configured=Normalize(stored as string,ipv6);
            if(!checkOverrides)return configured;
            var settings = new Settings { Version = 3 };
            uint status = GetInterfaceDnsSettings(id, ref settings);
            if (status != 0) throw new InvalidOperationException(SettingsChanged);
            try
            {
                if (settings.ServerCount != 0 || settings.ProfileCount != 0 ||
                    !string.IsNullOrWhiteSpace(Marshal.PtrToStringUni(settings.ProfileNameServer)))
                    throw new InvalidOperationException(Policy);
                if(!ipv6 && Normalize(Marshal.PtrToStringUni(settings.NameServer),false)!=configured)
                    throw new InvalidOperationException(SettingsChanged);
                return configured;
            }
            finally { FreeInterfaceDnsSettings(ref settings); }
        }

        public void Write(Guid id, bool ipv6, string? addresses)
        {
#if ADAPTER_READONLY
            throw new NotSupportedException("只读测试不能修改网卡。");
#else
            var settings = new Settings
            {
                Version = 3, Flags = ipv6 ? 3UL : 2UL,
                NameServer = Marshal.StringToHGlobalUni(addresses ?? string.Empty)
            };
            try
            {
                uint status = SetInterfaceDnsSettings(id, ref settings);
                if (status != 0) throw new InvalidOperationException($"Windows 未接受 DNS 设置（错误 {status}）。");
            }
            finally { Marshal.FreeHGlobal(settings.NameServer); }
#endif
        }
    }
}
