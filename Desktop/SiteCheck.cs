using System.Net;
using System.Net.Sockets;
using Microsoft.Win32;

namespace YinSi;

internal sealed class SiteCheckError(string reason):Exception(reason);
internal sealed record SiteResult(bool? OffersEch,SiteHandshake? Handshake,string? Notice,bool ClientVerified=false);

internal static class SiteAddress
{
    internal static string? Parse(string value)
    {
        value=value.Trim();
        if(value.Length is 0 or >8192 || value.Contains('\\') || value.Any(char.IsControl))return null;
        string raw=value.StartsWith("https://",StringComparison.OrdinalIgnoreCase)||
                   value.StartsWith("http://",StringComparison.OrdinalIgnoreCase)?value:"https://"+value;
        try
        {
            var authority=raw[(raw.IndexOf("://",StringComparison.Ordinal)+3)..].Split('/','?','#')[0];
            if(authority.Contains('@')||authority.Contains('%')||authority.Any(char.IsWhiteSpace)||
               !Uri.TryCreate(raw,UriKind.Absolute,out var uri)||uri.HostNameType!=UriHostNameType.Dns||
               uri.UserInfo.Length>0||!uri.IsDefaultPort)return null;
            string host=uri.IdnHost.ToLowerInvariant();
            if(host.EndsWith('.'))host=host[..^1];
            return SiteDns.PublicName(host) && !host.EndsWith(".example",StringComparison.Ordinal)?host:null;
        }
        catch(UriFormatException){return null;}
        catch(ArgumentException){return null;}
    }
    internal static bool Public(IPAddress ip)
    {
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        var b=ip.GetAddressBytes();
        if(b.Length==16)
            return (b[0]&0xe0)==0x20 && !(b[0]==0x20 && b[1]==1 && b[2]==13 && b[3]==184);
        return b[0] is not (0 or 10 or 127 or >=224)
            && !(b[0]==100 && b[1] is >=64 and <=127)
            && !(b[0]==169 && b[1]==254)
            && !(b[0]==172 && b[1] is >=16 and <=31)
            && !(b[0]==192 && (b[1]==168 || (b[1]==0 && b[2] is 0 or 2)))
            && !(b[0]==198 && (b[1] is 18 or 19 || (b[1]==51 && b[2]==100)))
            && !(b[0]==203 && b[1]==0 && b[2]==113);
    }
}

internal static class SiteCheck
{
    internal static bool IsProtected()
    {
        try{return GlobalDns.Read() is {} saved && MachineService.Running && AdapterDns.Matches(saved);}
        catch{return false;}
    }
    static void Guard()
    {
        if(!IsProtected())throw new SiteCheckError("当前网卡的保护未生效或网络已变化，请回到主面板重新检测。");
    }
    static bool Isolated()
    {
        if(GlobalDns.Elevated || !RegularChrome.Installed)return false;
        foreach(var hive in new[]{Registry.LocalMachine,Registry.CurrentUser})
        foreach(string prefix in new[]{@"SOFTWARE\Policies\Google\Chrome",@"SOFTWARE\Policies\Google\Chrome\Recommended"})
        {
            using var policy=hive.OpenSubKey(prefix);
            if(policy?.GetValue("UserDataDir")!=null)return false;
        }
        return true;
    }
    internal static async Task<SiteResult> Run(string host,Resolver server,Action<string> progress,CancellationToken ct)
    {
        if(SiteAddress.Parse(host)!=host)throw new SiteCheckError("请填写一个公开网站的域名。");
        Guard();
        progress("正在验证 Windows 加密查询…");
        if(!await GlobalDns.VerifyWindows(server,ct))throw new SiteCheckError("系统查址未通过验证，未连接目标网站。");
        ct.ThrowIfCancellationRequested();
        Guard();
        progress("正在查询网站的 ECH 配置…");
        var offer=await SiteDns.OffersEchAsync(host,ct);
        ct.ThrowIfCancellationRequested();
        if(!Isolated())return new(offer,null,"请以普通用户身份使用可独立启动的 Chrome。暂未访问网站。");
        try
        {
            var addrs=await Dns.GetHostAddressesAsync(host+".",ct);
            if(addrs.Length==0 || addrs.Any(x=>!SiteAddress.Public(x)))
                return new(offer,null,"检测仅支持公网地址，已停止连接。");
        }
        catch(SocketException){return new(offer,null,"没有查到可用的公网地址，未连接网站。");}

        progress("正在核对临时 Chrome 的查询回执…");
        bool arrived=false;
        try
        {
            var answer=await SiteChrome.TestAsync(host,async (id,token)=>{
                arrived=await server.Seen(id,token);
                Guard();
                return arrived;
            },progress,ct);
            ct.ThrowIfCancellationRequested();
            Guard();
            return new(offer,answer,answer==null?"没有取得主站的有效 TLS 数据。连接失败、证书异常或浏览器限制均可能导致此结果。":null,arrived);
        }
        catch(SiteCheckError){throw;}
        catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
        catch(Exception)
        {
            ct.ThrowIfCancellationRequested();
            return new(offer,null,"未取得握手结果。请检查网络并使用支持调试管道的新版 Chrome。",arrived);
        }
    }
}
