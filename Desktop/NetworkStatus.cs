using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace YinSi;

internal record NetworkReport(string LanTitle, string LanDetail, bool? LanSafe,
    string DnsTitle, string DnsDetail, bool? DnsSafe, string Adapter);

/// <summary>Local configuration only. A Windows DNS check cannot attest to a Chrome connection.</summary>
internal static class NetworkStatus
{
    private static readonly object TrafficLock = new();
    private static NetworkInterface? trafficNic;
    private static long nextScan;
    private static string? previousAdapter;
    private static long previousBytes;

    static NetworkStatus()
    {
        // Keep the interface object briefly, but ask Windows for fresh counters
        // on every tick. Address changes invalidate the cache immediately.
        try { NetworkChange.NetworkAddressChanged += (_, _) => Interlocked.Exchange(ref nextScan, 0); }
        catch (Exception ex) when (ex is NetworkInformationException or NotSupportedException) { }
    }

    // Use only a single active gateway. On VPN + Wi-Fi or multiple gateways it is
    // safer to report unavailable than to double count or combine two baselines.
    public static long BytesTransferred()
    {
        lock (TrafficLock)
        {
            try
            {
                var now = Environment.TickCount64;
                if (now >= Interlocked.Read(ref nextScan))
                {
                    Interlocked.Exchange(ref nextScan, now + 5000);
                    var eligible = NetworkInterface.GetAllNetworkInterfaces()
                        .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                                    n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                                    n.GetIPProperties().GatewayAddresses.Count > 0)
                        .Take(2).ToArray();
                    trafficNic = eligible.Length == 1 ? eligible[0] : null;
                }
                if (trafficNic is { } nic)
                {
                    var stats = nic.GetIPStatistics();
                    long total = checked(stats.BytesReceived + stats.BytesSent);
                    bool changed = previousAdapter != null &&
                        (previousAdapter != nic.Id || total < previousBytes);
                    previousAdapter = nic.Id;
                    previousBytes = total;
                    return changed ? -1 : total;
                }
            }
            catch (Exception ex) when (ex is NetworkInformationException or InvalidOperationException
                                            or NotSupportedException or OverflowException)
            {
                trafficNic = null;
                Interlocked.Exchange(ref nextScan, 0);
            }
            previousAdapter = null;
            return -1;
        }
    }

    // Only fixed ASCII state labels leave the helper. No adapter names, IPs, DNS
    // templates or resolver logs are included. Read the active firewall policy,
    // not profiles for networks that aren't currently in use.
    private const string InspectScript = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $status = [ordered]@{Link='unknown'; Lan='unknown'; Dns='unknown'}
        $active = @(Get-NetIPInterface | Where-Object {
            $_.ConnectionState -eq 'Connected' -and $_.InterfaceIndex -ne 1
        } | Select-Object -ExpandProperty InterfaceIndex -Unique)
        $nic = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
        if (!$active.Count) {
            $status.Link = 'offline'
        } elseif ($active.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].InterfaceIndex -ne $active[0]) {
            $status.Link = 'mixed'
        } else {
            $index = $active[0]
            $status.Link = switch ([int]$nic[0].InterfaceType) { 71 {'wifi'} 6 {'wired'} default {'physical'} }
            try {
                $p = @(Get-NetConnectionProfile | Where-Object { $_.InterfaceIndex -eq $index })
                if ($p.Count -eq 1) {
                    $category = [string]$p[0].NetworkCategory
                    $ruleName = if ($category -eq 'DomainAuthenticated') { 'Domain' } else { $category }
                    $fw = Get-NetFirewallProfile -PolicyStore ActiveStore -Name $ruleName
                    if ((Get-Service -Name mpssvc).Status -ne 'Running' -or $fw.Enabled -eq 'False') {
                        $status.Lan = 'off'
                    } elseif ($fw.Enabled -eq 'True' -and $fw.DefaultInboundAction -eq 'Allow') {
                        $status.Lan = 'allow'
                    } elseif ($fw.Enabled -eq 'True' -and $fw.DefaultInboundAction -eq 'Block') {
                        $status.Lan = $category
                    }
                }
            } catch {}
            try {
                $servers = @((Get-DnsClientServerAddress -InterfaceIndex $index).ServerAddresses |
                    Where-Object { $_ } | Select-Object -Unique)
                $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
                $profilePath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\' +
                    ([guid]$nic[0].InterfaceGuid).ToString('B') + '\DohProfileSettings'
                $custom = if (Test-Path -LiteralPath $profilePath) {
                    @(Get-ChildItem -LiteralPath $profilePath -Recurse | Where-Object { $_.ValueCount -gt 0 }).Count
                } else { 0 }
                if ((Test-Path -LiteralPath $policyPath) -or $custom -or @(Get-DnsClientNrptPolicy -Effective).Count) {
                    $status.Dns = 'custom'
                } elseif ($servers.Count -gt 0) {
                    $templates = @(Get-DnsClientDohServerAddress)
                    $state = 'strict'
                    foreach ($address in $servers) {
                        if ([System.Net.IPAddress]::IsLoopback([ipaddress]$address)) {
                            $state = 'custom'
                            break
                        }
                        $entries = @($templates | Where-Object { [ipaddress]$_.ServerAddress -eq [ipaddress]$address })
                        if ($entries.Count -ne 1 -or $entries[0].AutoUpgrade -ne $true -or
                            $entries[0].AllowFallbackToUdp -ne $false -or $entries[0].DohTemplate -notlike 'https://*') {
                            $state = 'unconfirmed'
                        }
                    }
                    $status.Dns = $state
                }
            } catch {}
        }
        $status | ConvertTo-Json -Compress
        """;

    public static async Task<NetworkReport> InspectAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,
            @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = true, RedirectStandardError = true,
            ArgumentList = { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", InspectScript }
        };
        using var helper = new Process { StartInfo = start };
        try
        {
            if (!helper.Start()) return Unknown();
            using var stop = timeout.Token.Register(() =>
            {
                try { if (!helper.HasExited) helper.Kill(); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            });
            var output = helper.StandardOutput.ReadToEndAsync(timeout.Token);
            var errors = helper.StandardError.ReadToEndAsync(timeout.Token);
            await helper.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            await Task.WhenAll(output, errors).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (timeout.IsCancellationRequested || helper.ExitCode != 0) return Unknown();
            using var data = JsonDocument.Parse(await output.ConfigureAwait(false));
            var root = data.RootElement;
            return Describe(root.GetProperty("Link").GetString(), root.GetProperty("Lan").GetString(),
                root.GetProperty("Dns").GetString());
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return Unknown(); }
        catch (Exception ex) when (ex is IOException or JsonException or InvalidOperationException
            or System.ComponentModel.Win32Exception or System.Collections.Generic.KeyNotFoundException)
        {
            ct.ThrowIfCancellationRequested();
            return Unknown();
        }
    }

    private static NetworkReport Unknown() => Describe(null, null, null);

    internal static NetworkReport Describe(string? link, string? lan, string? dns)
    {
        if (link is "mixed" or "offline")
        {
            var multi = link == "mixed";
            var reason = multi ? "检测到多条连接或虚拟网卡，无法确定实际使用的网络。" : "没有检测到活动网络，请连接网络后重试。";
            return new("暂无法确认", reason, null, "暂无法确认", reason, null, multi ? "多条或虚拟连接" : "未连接");
        }
        var adapter = link switch { "wifi" => "Wi-Fi", "wired" => "有线网络", "physical" => "物理网卡", _ => "未知网络" };
        (string title, string detail, bool? safe) local = lan switch
        {
            "Public" => ("公用网络", "Windows 防火墙已开启，默认阻止未获允许的传入连接。", true),
            "Private" => ("专用网络", "防火墙已开启。多人共用 Wi-Fi 时，建议改用公用网络。", false),
            "DomainAuthenticated" => ("域网络", "Windows 防火墙已开启，网络规则由组织管理。", null),
            "off" => ("防火墙未启用", "请在 Windows 安全中心核对防火墙或第三方防护。", false),
            "allow" => ("允许传入连接", "防火墙默认放行传入连接，请检查 Windows 防火墙规则。", false),
            _ => ("暂无法确认", "请在 Windows 安全中心查看当前网络和防火墙。", null)
        };
        (string title, string detail, bool? safe) resolver = dns switch
        {
            "strict" => ("已设仅加密", "当前网卡的 DNS 均已设置加密并禁用明文回退。实际连接需另行验证。", true),
            "unconfirmed" => ("未确认仅加密", "其他应用可能使用普通 DNS。请单独验证实际查询路径。", false),
            "custom" => ("有自定义规则", "系统由本地服务或自定义策略处理 DNS，无法确认是否仅使用加密。", null),
            _ => ("暂无法确认", "未能核实系统 DNS 配置。请单独验证实际查询路径。", null)
        };
        return new(local.title, local.detail, local.safe, resolver.title, resolver.detail, resolver.safe, adapter);
    }
}
