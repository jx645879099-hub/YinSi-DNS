using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace YinSi;

// No automatic discovery of internal domains. Exception rules are explicit,
// private to one network and evaluated before public DNS and any cache.
internal sealed record LanRule(string Network, string Server, string[] Suffixes);

internal sealed class LanDns : IDisposable
{
    readonly IPEndPoint server;
    readonly string network;
    readonly byte[][] names;
    readonly CancellationTokenSource lifetime = new();
    readonly CancellationToken stop;

    internal LanDns(LanRule rule)
    {
        if (rule.Network is not { Length: 64 } || !rule.Network.All(char.IsAsciiHexDigit) ||
            rule.Suffixes is not { Length: > 0 and <= 16 })
            throw new ArgumentException("内网规则无效，请重新设置。");
        network = rule.Network;
        server = new IPEndPoint(PrivateAddress(rule.Server), 53);
        names = rule.Suffixes.Select(Normalize).Distinct().Select(Wire).ToArray();
        stop = lifetime.Token;
    }

    internal static LanRule Capture(string server, string suffixes)
    {
        var address = PrivateAddress(server);
        if (string.IsNullOrWhiteSpace(suffixes) || suffixes.Length > 4096)
            throw new ArgumentException("请填写内网域名后缀。");
        var list = suffixes.Replace(',', ' ').Replace('，', ' ')
            .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
            .Select(Normalize).Distinct().ToArray();
        if (list.Length is < 1 or > 16)
            throw new ArgumentException("请填写 1 到 16 个内网域名后缀，使用逗号或空格分隔。");
        var route = Current(address) ?? throw new InvalidOperationException(
            "无法确认唯一的当前网络或内网 DNS 地址不可用。请检查 Wi-Fi、网卡和内网地址。");
        return new(route.Id, address.ToString(), list);
    }

    static IPAddress PrivateAddress(string input)
    {
        if (!string.IsNullOrWhiteSpace(input) && IPAddress.TryParse(input.Trim(), out var ip) &&
            ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() == input.Trim())
        {
            byte[] b = ip.GetAddressBytes();
            if (b[3] is not (0 or 255) && (b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 ||
                b[0] == 192 && b[1] == 168)) return ip;
        }
        throw new ArgumentException("请填写内网 DNS 的私有 IPv4 地址，例如 192.168.1.53。末段不能是 0 或 255。");
    }

    static string Normalize(string s)
    {
        const string message = "请填写具体内网域名，如 corp.internal 或 office.example.com。不要填网址、通配符、IP 或公共后缀。";
        if (string.IsNullOrWhiteSpace(s) || s.Length > 254 || s.Any(c => !char.IsAscii(c)))
            throw new ArgumentException(message);
        s = s.ToLowerInvariant();
        if (s.EndsWith('.')) s = s[..^1];
        string[] labels = s.Split('.');
        if (s.Length > 253 || labels.Length < 2 || labels.Any(x =>
                x.Length is < 1 or > 63 || x[0] == '-' || x[^1] == '-' ||
                x.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')) ||
            labels[^1].Length < 2 || !labels[^1].Any(char.IsAsciiLetter) ||
            labels[^1] is "arpa" or "onion" or "localhost" or "invalid" ||
            IPAddress.TryParse(s, out _) ||
            (labels.Length == 2 && labels[^1] is not ("internal" or "local" or "intranet" or "lan" or "corp")))
            throw new ArgumentException(message);
        return s;
    }

    internal static bool Matches(LanRule rule, string hostname)
    {
        var host = hostname.Trim().TrimEnd('.');
        return rule.Suffixes.Any(value =>
        {
            string suffix = Normalize(value);
            return host.Equals(suffix, StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase);
        });
    }

    static byte[] Wire(string suffix)
    {
        byte[] name = new byte[suffix.Length + 2];
        int offset = 0;
        foreach (var label in suffix.Split('.'))
        {
            name[offset++] = (byte)label.Length;
            offset += Encoding.ASCII.GetBytes(label, name.AsSpan(offset));
        }
        return name;
    }

    // Independent of link status: even after roaming, a matched name must
    // still be claimed here so that it can never fall through to public DoH.
    internal bool Handles(byte[] query)
    {
        if (query.Length is < 17 or > 4096 || (query[2] & 0xf8) != 0 ||
            query[4] != 0 || query[5] != 1) return false;
        int end = 12;
        while (end < query.Length && query[end] is >= 1 and <= 63)
            end += query[end] + 1;
        if (end + 5 > query.Length || end - 12 >= 255 || query[end] != 0 ||
            query[end + 3] != 0 || query[end + 4] != 1) return false;
        // Compare only at actual label boundaries, even if a label contains
        // literal dots or binary data. SRV queries may contain underscores.
        for (int p = 12; p < end; p += query[p] + 1)
            foreach (var name in names)
                if (name.Length == end + 1 - p && Ascii.EqualsIgnoreCase(query.AsSpan(p, name.Length), name))
                    return true;
        return false;
    }

#if LAN_PROBE
    internal Func<string?>? SimulatedNetwork;
    internal LanDns(LanRule rule, int loopbackPort, Func<string?> simulatedNetwork) : this(rule)
    {
        SimulatedNetwork = simulatedNetwork;
        server = new IPEndPoint(IPAddress.Loopback, loopbackPort);
    }
#endif

    int? Index()
    {
#if LAN_PROBE
        // Even a test bug may not contact a LAN server.
        return SimulatedNetwork?.Invoke() == network && server.Address.Equals(IPAddress.Loopback) ? 1 : null;
#else
        var route = Current(server.Address);
        return route?.Id == network ? route.Index : null;
#endif
    }

    internal async Task<byte[]?> ResolveAsync(byte[] query, CancellationToken ct)
    {
        if (!Handles(query) || ct.IsCancellationRequested || stop.IsCancellationRequested) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct, stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(4));
            var token = deadline.Token;
            if (Index() is not int index) return null;
            byte[] request = query.ToArray();
            RandomNumberGenerator.Fill(request.AsSpan(0, 2));
            foreach (bool tcp in new[] { false, true })
            {
                if (tcp && Index() != index) return null;
                token.ThrowIfCancellationRequested();
                using var socket = new Socket(AddressFamily.InterNetwork, tcp ? SocketType.Stream : SocketType.Dgram,
                    tcp ? ProtocolType.Tcp : ProtocolType.Udp);
                // WinSock IP_UNICAST_IF takes the adapter index in network byte order.
                socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(index));
                await socket.ConnectAsync(server, token).ConfigureAwait(false);
                if (Index() != index) return null;
                byte[] answer;
                if (tcp)
                {
                    using var io = new NetworkStream(socket);
                    byte[] length = new byte[2];
                    BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)request.Length);
                    await io.WriteAsync(length, token).ConfigureAwait(false);
                    await io.WriteAsync(request, token).ConfigureAwait(false);
                    await io.ReadExactlyAsync(length, token).ConfigureAwait(false);
                    answer = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                    await io.ReadExactlyAsync(answer, token).ConfigureAwait(false);
                }
                else
                {
                    // Connected UDP only accepts responses from the selected endpoint.
                    if (await socket.SendAsync(request, SocketFlags.None, token).ConfigureAwait(false) != request.Length)
                        return null;
                    answer = new byte[65535];
                    int n = await socket.ReceiveAsync(answer, SocketFlags.None, token).ConfigureAwait(false);
                    Array.Resize(ref answer, n);
                }
                if (answer.Length < 12 || request[0] != answer[0] || request[1] != answer[1] ||
                    (answer[2] & 0xf8) != 0x80 || Index() != index || token.IsCancellationRequested) return null;
                if ((answer[2] & 2) != 0) continue; // TC: retry same server via TCP only
                query.AsSpan(0, 2).CopyTo(answer);
                return answer; // DnsRelay validates the echoed question before returning it.
            }
        }
        catch (Exception e) when (e is SocketException or IOException or OperationCanceledException or
            InvalidOperationException or ArgumentException or NotSupportedException) { }
        return null;
    }

    int disposed;
    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        lifetime.Cancel();
        lifetime.Dispose();
    }

    internal static string? NetworkId() => Current(null)?.Id;
    sealed record Route(string Id, int Index);
    static Route? Current(IPAddress? target)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
                n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback);
            if (nic == null || nic.NetworkInterfaceType is not (NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.Ethernet) ||
                !Guid.TryParse(nic.Id, out Guid id) || id == Guid.Empty) return null;
            var props = nic.GetIPProperties();
            int index = props.GetIPv4Properties().Index;
            if (index <= 0 || !props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork)) return null;
            if (target != null)
            {
                uint dest = BinaryPrimitives.ReadUInt32BigEndian(target.GetAddressBytes());
                foreach (var source in props.UnicastAddresses.Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork))
                {
                    if (source.Address.Equals(target)) return null;
                    uint own = BinaryPrimitives.ReadUInt32BigEndian(source.Address.GetAddressBytes());
                    uint mask = BinaryPrimitives.ReadUInt32BigEndian(source.IPv4Mask.GetAddressBytes());
                    if (dest == (own & mask) || dest == (own | ~mask)) return null;
                }
            }
            Guid profile = WindowsProfile(id);
            if (profile == Guid.Empty) return null;
            var name = Encoding.ASCII.GetBytes($"YinSi-LAN-v1/{id:N}/{profile:N}");
            return new Route(Convert.ToHexString(SHA256.HashData(name)), index);
        }
        catch { return null; } // Missing profile or permission: keep the exception closed.
    }

    // Windows Network List Manager (netlistmgr.h). Request IDs, never SSIDs,
    // account details or network names. See INetworkConnection::GetAdapterId
    // and INetwork::GetNetworkId. Unused methods occupy their COM vtable slots.
    [ComImport, Guid("DCB00000-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    interface IManager
    {
        void GetNetworks(); void GetNetwork();
        void GetNetworkConnections(out IConnections list);
    }

    [ComImport, Guid("DCB00006-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    interface IConnections
    {
        void NewEnum();
        [PreserveSig] int Next(uint count, out IConnection connection, out uint fetched);
    }

    [ComImport, Guid("DCB00005-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    interface IConnection
    {
        void GetNetwork(out INetwork network);
        void IsConnectedToInternet();
        void IsConnected([MarshalAs(UnmanagedType.VariantBool)] out bool connected);
        void GetConnectivity(); void GetConnectionId();
        void GetAdapterId(out Guid id);
    }

    [ComImport, Guid("DCB00002-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    interface INetwork
    {
        void GetName(); void SetName(); void GetDescription(); void SetDescription();
        void GetNetworkId(out Guid id);
    }

    static readonly object profileLock = new();
    static Guid WindowsProfile(Guid adapter)
    {
        lock (profileLock)
        {
            var cls = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"), true)!;
            var manager = (IManager)Activator.CreateInstance(cls)!;
            try
            {
                manager.GetNetworkConnections(out var connections);
                try
                {
                    Guid profile = Guid.Empty;
                    while (true)
                    {
                        int hr = connections.Next(1, out var connection, out uint count);
                        if (hr == 1 && count == 0) return profile;
                        if (hr != 0 || count != 1 || connection == null) return Guid.Empty;
                        try
                        {
                            connection.IsConnected(out bool connected);
                            if (!connected) continue;
                            connection.GetAdapterId(out Guid id);
                            if (id != adapter || profile != Guid.Empty) return Guid.Empty;
                            connection.GetNetwork(out var network);
                            try {network.GetNetworkId(out profile);}
                            finally {Marshal.ReleaseComObject(network);}
                        }
                        finally {Marshal.ReleaseComObject(connection);}
                    }
                }
                finally {Marshal.ReleaseComObject(connections);}
            }
            finally {Marshal.ReleaseComObject(manager);}
        }
    }
}
