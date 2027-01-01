using System.IO;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Win32;

namespace YinSi;

internal sealed class Options
{
    internal static readonly string Data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "YinSiCommunity");
    static string FilePath => Path.Combine(Data, "settings.json");
    public bool EnableAtStart {get;set;}
    public bool Notify {get;set;} = true;
    public static Options Load()
    {
        Directory.CreateDirectory(Data);
        try { return JsonSerializer.Deserialize<Options>(File.ReadAllBytes(FilePath)) ?? new(); }
        catch { return new(); }
    }

    public void Save()
    {
        File.WriteAllBytes(FilePath+".new", JsonSerializer.SerializeToUtf8Bytes(this));
        File.Move(FilePath+".new",FilePath,true);
    }
    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string StartupName = "YinSiCommunityGlobal";
    static string StartupCommand => "\"" + Environment.ProcessPath + "\" --tray";
    public static bool Startup
    {
        get
        {
            using var key=Registry.CurrentUser.OpenSubKey(RunKey);
            return key?.GetValue(StartupName) as string == StartupCommand;
        }
        set
        {
            using var key=Registry.CurrentUser.CreateSubKey(RunKey);
            if (value) key.SetValue(StartupName,StartupCommand);
            else if (Startup) key.DeleteValue(StartupName,false);
        }
    }
}

internal record Snapshot(long Queries,long Bytes,long? Millis,bool Secondary=false)
{
    internal bool HasStats=>Queries>=0 && Bytes>=0;
}

internal sealed class ProbeHistory
{
    readonly Queue<bool> results=new();
    internal long? Millis {get;private set;}
    internal DateTime? Last {get;private set;}
    internal string Rate=>results.Count==0?"暂无记录":$"最近 {results.Count} 次成功率  {100.0*results.Count(x=>x)/results.Count:0}%";
    internal void Add(long? ms)
    {
        if(results.Count==10)results.Dequeue();
        results.Enqueue(ms.HasValue);
        Millis=ms;
        if(ms.HasValue)Last=DateTime.Now;
    }
}

internal sealed class Resolver : IDisposable
{
    internal RelayPolicy Policy {get;}
    readonly HttpClient main;
    readonly HttpClient? backup;
    bool secondary;
    public string Template => Policy.Primary.Root+"dns-query";
    internal Resolver():this(RelayPolicy.Load()) {}
    internal Resolver(DohEndpoint endpoint):this(new RelayPolicy(endpoint)) {}
    internal Resolver(RelayPolicy policy,Func<DohEndpoint,HttpMessageHandler>? factory=null)
    {
        Policy=policy;
        main=Create(policy.Primary,factory);
        if(policy.Backup!=null)backup=Create(policy.Backup,factory);
    }
    static HttpClient Create(DohEndpoint endpoint,Func<DohEndpoint,HttpMessageHandler>? factory)=>
        new(factory?.Invoke(endpoint)??new SocketsHttpHandler{ AllowAutoRedirect=false,UseCookies=false,UseProxy=false,
            ConnectCallback=endpoint.Connect,
            AutomaticDecompression=DecompressionMethods.None, PooledConnectionLifetime=TimeSpan.FromMinutes(8),
            ConnectTimeout=TimeSpan.FromSeconds(5) })
        {
            BaseAddress=new Uri(endpoint.Root),
            DefaultRequestVersion=HttpVersion.Version20,DefaultVersionPolicy=HttpVersionPolicy.RequestVersionOrLower,
            MaxResponseContentBufferSize=65536, Timeout=TimeSpan.FromSeconds(10)
        };

    static async Task Probe(HttpClient http,CancellationToken ct)
    {
        var wire=Convert.FromBase64String("AAABAAABAAAAAAAAB2V4YW1wbGUDb3JnAAABAAE=");
        using var data = new ByteArrayContent(wire);
        data.Headers.ContentType=new MediaTypeHeaderValue("application/dns-message");
        using var res=await http.PostAsync("dns-query",data,ct);
        res.EnsureSuccessStatusCode();
        var answer=await res.Content.ReadAsByteArrayAsync(ct);
        if(res.Content.Headers.ContentType?.MediaType!="application/dns-message" ||
           answer.Length<=wire.Length || answer[0]!=0 || answer[1]!=0 || (answer[2]&0xfa)!=128 ||
           (answer[3]&15)!=0 || answer[4]!=0 || answer[5]!=1 || (answer[6]|answer[7])==0 ||
           !answer.AsSpan(12,wire.Length-12).SequenceEqual(wire.AsSpan(12)) || !HasAddress(wire,answer))
            throw new InvalidDataException();
    }

    // The fixed test name has direct IPv4 addresses. Reject a claimed
    // answer count if the packet ends early or contains no complete A RR.
    static bool HasAddress(byte[] question,byte[] message)
    {
        int U16(int offset)=>(message[offset]<<8)|message[offset+1];
        var name=question.AsSpan(12,question.Length-16);
        int p=question.Length;
        bool found=false;
        for(int n=U16(6);n>0;n--)
        {
            if(p+2>message.Length)return false;
            if(U16(p)==0xc00c)p+=2;
            else if(message.AsSpan(p).StartsWith(name))p+=name.Length;
            else return false;
            if(p+10>message.Length)return false;
            int len=U16(p+8);
            if(U16(p)==1 && U16(p+2)==1 && len==4)found=true;
            p+=10+len;
            if(p>message.Length)return false;
        }
        return found;
    }

    public async Task<Snapshot> MeasureAsync(bool testDns,CancellationToken ct)
    {
        long? ms=null;
        if(testDns)
        {
            var watch=Stopwatch.StartNew();
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
            if(backup!=null)limit.CancelAfter(TimeSpan.FromSeconds(3));
            try {await Probe(main,limit.Token);secondary=false;}
            catch(Exception e) when(backup!=null && !ct.IsCancellationRequested &&
                e is HttpRequestException or IOException or InvalidDataException or OperationCanceledException)
            {
                await Probe(backup,ct);
                secondary=true;
            }
            ms=watch.ElapsedMilliseconds; // includes any failover, never /stats
        }
        try
        {
            var http=secondary?backup!:main;
            using var json=JsonDocument.Parse(await http.GetByteArrayAsync("stats",ct));
            return new(json.RootElement.GetProperty("queries").GetInt64(),
                       json.RootElement.GetProperty("bytes").GetInt64(),ms,secondary);
        }
        catch(Exception) when(!ct.IsCancellationRequested)
        {
            // An unavailable counter is not a failed DNS request.
            return new(-1,-1,ms,secondary);
        }
    }
    static async Task<bool> Receipt(HttpClient http,string nonce,CancellationToken ct)
    {
        using var json=JsonDocument.Parse(await http.GetByteArrayAsync("probe/"+nonce,ct));
        return json.RootElement.GetProperty("seen").GetBoolean();
    }
    internal async Task<string?> ReceivedBy(string nonce,CancellationToken ct)
    {
        if(backup==null)return await Receipt(main,nonce,ct)?"主服务器":null;
        var first=secondary?backup:main;
        var other=secondary?main:backup;
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(2));
        try {if(await Receipt(first,nonce,limit.Token))return first==main?"主服务器":"备用服务器";}
        catch(Exception) when(!ct.IsCancellationRequested){}
        return await Receipt(other,nonce,ct)?(other==main?"主服务器":"备用服务器"):null;
    }
    public async Task<bool> Seen(string nonce,CancellationToken ct)=>await ReceivedBy(nonce,ct)!=null;
    public void Dispose(){main.Dispose();backup?.Dispose();}
}
