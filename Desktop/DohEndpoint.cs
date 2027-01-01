using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace YinSi;

// No default resolver. Bootstrap with the numerical address; HTTPS still uses
// the configured hostname for SNI and normal certificate validation.
internal sealed class DohEndpoint
{
    internal string Host {get;}
    internal string Ip {get;}
    internal int Port {get;}
    readonly string token;
    internal string Root => $"https://{Host}:{Port}/{token}/";
    internal static string DirectoryPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "YinSiCommunity");
    static string Store => Path.Combine(DirectoryPath,"endpoint.bin");

    internal DohEndpoint(string host,string ip,int port,string token)
    {
        Host=host.Trim().ToLowerInvariant();
        if(Host.Length is <3 or >253 || !Host.Contains('.') ||
           Uri.CheckHostName(Host)!=UriHostNameType.Dns ||
           Host.Split('.').Any(s=>s.Length is <1 or >63 || s.StartsWith('-') || s.EndsWith('-') ||
                                !s.All(c=>char.IsAsciiLetterOrDigit(c)||c=='-')))
            throw new ArgumentException("请填写证书对应的纯域名，例如 dns.example.com。");
        if(!IPAddress.TryParse(ip.Trim(),out var address) || address.AddressFamily!=AddressFamily.InterNetwork ||
           address.ToString()!=ip.Trim() || address.GetAddressBytes()[0] is 0 or >=224)
            throw new ArgumentException("请填写服务器的 IPv4 地址。");
        if(port is <1 or >65535)throw new ArgumentException("端口应在 1 到 65535 之间。");
        if(token.Length!=64||!token.All(c=>c is >= '0' and <= '9' or >= 'a' and <= 'f'))
            throw new ArgumentException("访问码应为 64 位小写十六进制字符。");
        Ip=address.ToString();
        Port=port;
        this.token=token;
    }

    internal byte[] Pack()=>Encoding.ASCII.GetBytes($"{Host}\n{Ip}\n{Port}\n{token}");

    internal static DohEndpoint Unpack(byte[] data)
    {
        if(data.Length>512)throw new InvalidDataException();
        var parts=Encoding.ASCII.GetString(data).Split('\n');
        if(parts.Length!=4 || !int.TryParse(parts[2],out int port))throw new InvalidDataException();
        return new DohEndpoint(parts[0],parts[1],port,parts[3]);
    }

    internal static DohEndpoint Load()
    {
        byte[] raw=ProtectedData.Unprotect(File.ReadAllBytes(Store),null,DataProtectionScope.CurrentUser);
        try{return Unpack(raw);}
        finally{CryptographicOperations.ZeroMemory(raw);}
    }

    internal void Save()
    {
        var raw=Pack();
        try{ ProtectUserFile(Store,raw); }
        finally{ CryptographicOperations.ZeroMemory(raw); }
    }
    internal static void ProtectUserFile(string path,byte[] raw)
    {
        var directory=Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        if(directory.Attributes.HasFlag(FileAttributes.ReparsePoint))throw new IOException();
        var tmp=Path.Combine(directory.FullName,Path.GetRandomFileName());
        try
        {
            byte[] cipher=ProtectedData.Protect(raw,null,DataProtectionScope.CurrentUser);
            using(var output=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {output.Write(cipher);output.Flush(true);}
            File.Move(tmp,path,true);
        }
        finally
        {
            if(File.Exists(tmp))File.Delete(tmp);
        }
    }

    internal async ValueTask<Stream> Connect(SocketsHttpConnectionContext context,CancellationToken ct)
    {
        if(context.DnsEndPoint.Host!=Host || context.DnsEndPoint.Port!=Port)throw new IOException();
        var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp){NoDelay=true};
        try
        {
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Parse(Ip),Port),ct).ConfigureAwait(false);
            return new NetworkStream(socket,ownsSocket:true);
        }
        catch {socket.Dispose();throw;}
    }
}
