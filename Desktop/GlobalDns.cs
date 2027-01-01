using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace YinSi;

internal enum Outcome
{
    Ok=0, Cancelled=10, NotElevated, Offline, Already, Adapter,
    Install, Local, Write, Probe, Recovery, Cleanup, Storage, Busy, NotPackaged, Unknown, Update, Reverted
}

internal static class GlobalDns
{
    internal const string RegistryPath=@"SOFTWARE\YinSiCommunity\Dns";
    internal static bool Elevated => new WindowsPrincipal(WindowsIdentity.GetCurrent())
        .IsInRole(WindowsBuiltInRole.Administrator);
    internal static bool HasBackup
    {
        get
        {
            try {using var key=Registry.LocalMachine.OpenSubKey(RegistryPath);return key?.GetValue("Backup")!=null;}
            catch {return true;} // do not hide recovery if we cannot inspect the saved state
        }
    }
    internal static AdapterSnapshot? Read()
    {
        using var key=Registry.LocalMachine.OpenSubKey(RegistryPath);
        if(key?.GetValue("Backup") is not string json)return null;
        var saved=JsonSerializer.Deserialize<AdapterSnapshot>(json);
        if(saved==null || saved.Id==Guid.Empty)throw new InvalidDataException();
        return saved;
    }

    internal static async Task<Outcome> Request(bool enable,bool update=false)
    {
        try
        {
            var start=new ProcessStartInfo(Environment.ProcessPath!)
            {
                UseShellExecute=true,Verb="runas",WorkingDirectory=Environment.SystemDirectory,
                WindowStyle=ProcessWindowStyle.Hidden,
                Arguments=update?"--update-dns "+WindowsIdentity.GetCurrent().User!.Value:enable?"--enable-dns":"--restore-dns"
            };
            using var proc=await Task.Run(()=>Process.Start(start));
            if(proc==null)return Outcome.Cancelled;
            await proc.WaitForExitAsync();
            return Enum.IsDefined(typeof(Outcome),proc.ExitCode)?(Outcome)proc.ExitCode:Outcome.Unknown;
        }
        catch(Win32Exception ex) when(ex.NativeErrorCode==1223){return Outcome.Cancelled;}
        catch {return Outcome.NotElevated;}
    }

    internal static string Explain(Outcome result)=>result switch {
        Outcome.Cancelled=>"已取消 Windows 授权，网络设置保持原样。",
        Outcome.NotElevated=>"需要管理员同意才能更改网络。请从原来的 Windows 账号启动。",
        Outcome.Offline=>"无法确认私人服务器可用。请检查联网状态和账号配对。",
        Outcome.Update=>"未更新服务，请重新检测。若曾中断升级，请恢复原网络后重新开启。",
        Outcome.Reverted=>"更新验证未通过，已重新启动原服务。请重新检测。",
        Outcome.Already=>"已有一份网络备份。请先恢复原网络，再重新开启。",
        Outcome.Adapter=>"需要单一活动的 Wi-Fi 或有线网卡。请先断开 VPN 并检查网络设置。",
        Outcome.Install=>"无法启动本机服务。请检查 53 端口占用和 Windows 服务权限。",
        Outcome.Local=>"本机加密服务未通过测试，未切换系统 DNS。",
        Outcome.Write=>"系统未接受网络设置，已撤回本次更改。",
        Outcome.Probe=>"Windows 查询未通过验证，已恢复原网络。",
        Outcome.Recovery=>"未完全恢复，备份已保留。请点「恢复原网络」重试。",
        Outcome.Cleanup=>"已还原 DNS，服务文件待清理。请稍后再点「恢复原网络」。",
        Outcome.Storage=>"无法安全保存网卡备份。请检查管理员权限。",
        Outcome.Busy=>"另一个切换正在进行。请稍后重新检测。",
        Outcome.NotPackaged=>"请使用已发布的单文件版本。",
        _=>"未完成本次操作。请重新检测，如果提示恢复，请先恢复原网络。"
    };

    internal static async Task<bool> VerifyWindows(Resolver server,CancellationToken ct,Action<string>? via=null)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(12));
        var t=timeout.Token;
        var nonce=Guid.NewGuid().ToString("N");
        // An NXDOMAIN answer is expected. Only reception of this fresh absolute
        // name at our private resolver proves that the system query went there.
        try { await Dns.GetHostAddressesAsync("p-"+nonce+".example.org.",AddressFamily.InterNetwork,t); }
        catch(SocketException){}
        var path=await server.ReceivedBy(nonce,t);
        if(path==null)return false;
        via?.Invoke(path);
        return (await Dns.GetHostAddressesAsync("example.org.",AddressFamily.InterNetwork,t)).Length>0;
    }

    internal static async Task<bool> ProbeLocal(Resolver server,int port,CancellationToken ct)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(9));
        var t=timeout.Token;
        foreach(var ip in new[]{IPAddress.Loopback,IPAddress.IPv6Loopback})
        {
            string nonce=Guid.NewGuid().ToString("N");
            byte[] query=Convert.FromHexString("014B0100000100000000000022")
                .Concat(Encoding.ASCII.GetBytes("p-"+nonce))
                .Concat(Convert.FromHexString("076578616D706C65036F72670000010001")).ToArray();
            using var client=new UdpClient(ip.AddressFamily);
            client.Connect(ip,port);
            await client.SendAsync(query,t);
            var reply=(await client.ReceiveAsync(t)).Buffer;
            if(reply.Length<query.Length || reply[0]!=query[0] || reply[1]!=query[1] ||
               (reply[2]&0x80)==0 || (reply[3]&15) is not (0 or 3) || !await server.Seen(nonce,t))
                return false;
        }
        return true;
    }
}

// Reversible operations use a protected machine snapshot written and flushed
// before touching either DNS family. The restore path never requires a server,
// user credential, network connection or currently logged-in browser.
internal interface IDnsPlatform
{
    AdapterSnapshot? Load();
    AdapterSnapshot Capture();
    void Save(AdapterSnapshot s);
    void Clear();
    Task CheckRemote();
    void Install();
    Task<bool> CheckLocal();
    void Apply(AdapterSnapshot s);
    Task<bool> Confirm(AdapterSnapshot s);
    void Restore(AdapterSnapshot s);
    void Remove();
}

internal sealed class DnsTransaction(IDnsPlatform p)
{
    public async Task<Outcome> Enable()
    {
        var failure=Outcome.Storage;
        bool saved=false; bool switching=false;
        try
        {
            if(p.Load()!=null)return Outcome.Already;
            failure=Outcome.Offline;
            await p.CheckRemote();
            failure=Outcome.Adapter;
            var config=p.Capture();
            failure=Outcome.Storage;
            p.Save(config);
            saved=true;
            failure=Outcome.Install;
            p.Install();
            failure=Outcome.Local;
            if(!await p.CheckLocal())throw new IOException();
            failure=Outcome.Write;
            switching=true;
            p.Apply(config);
            failure=Outcome.Probe;
            if(!await p.Confirm(config))throw new IOException();
            return Outcome.Ok;
        }
        catch
        {
            if(saved)
            {
                if(!switching)
                {
                    try{p.Remove();p.Clear();}catch{return Outcome.Cleanup;}
                }
                else
                {
                    var rollback=Disable();
                    if(rollback!=Outcome.Ok)return rollback;
                }
            }
            return failure;
        }
    }
    public Outcome Disable()
    {
        try
        {
            var snapshot=p.Load();
            if(snapshot==null)return Outcome.Ok;
            p.Restore(snapshot);
        }
        catch {return Outcome.Recovery;}
        try { p.Remove();p.Clear();return Outcome.Ok; }
        catch {return Outcome.Cleanup;}
    }
}

internal sealed class WindowsPlatform : IDnsPlatform,IDisposable
{
    Resolver? remote;
    public AdapterSnapshot? Load()=>GlobalDns.Read();
    public AdapterSnapshot Capture()
    {
        MachineService.CheckInstallLocation();
        return AdapterDns.Capture();
    }
    public void Save(AdapterSnapshot s)
    {
        using var key=Registry.LocalMachine.CreateSubKey(GlobalDns.RegistryPath,true);
        if(key.GetValue("Backup")!=null)throw new IOException();
        key.SetValue("Backup", JsonSerializer.Serialize(s));
        key.Flush();
        if(Load()!=s)throw new InvalidDataException();
    }
    public void Clear()
    {
        using var key=Registry.LocalMachine.OpenSubKey(GlobalDns.RegistryPath,true);
        key!.DeleteValue("Backup",false);
        key.DeleteValue("RelayVersion",false);
        key.Flush();
    }
    public async Task CheckRemote()
    {
        remote=new Resolver();
        await remote.MeasureAsync(true,CancellationToken.None);
    }
    public void Install()=>MachineService.Install();
    public Task<bool> CheckLocal()=>GlobalDns.ProbeLocal(remote!,53,CancellationToken.None);
    public void Apply(AdapterSnapshot s)=>AdapterDns.Apply(s);
    public async Task<bool> Confirm(AdapterSnapshot s)
    {
        for(int i=0;i<2;i++)
        {
            await Task.Delay(650);
            if(AdapterDns.Matches(s)&&await GlobalDns.VerifyWindows(remote!,CancellationToken.None)
               &&MachineService.Running&&AdapterDns.Matches(s))return true;
        }
        return false;
    }
    public void Restore(AdapterSnapshot s)=>AdapterDns.Restore(s);
    public void Remove()=>MachineService.Remove();
    public void Dispose()=>remote?.Dispose();
}
