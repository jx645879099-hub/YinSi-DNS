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

internal record Snapshot(long Queries,long Bytes,long Millis);
internal sealed class Resolver : IDisposable
{
    readonly HttpClient http;
    readonly string root;
    public string Template => root+"dns-query";
    public Resolver():this(DohEndpoint.Load()) {}
    internal Resolver(DohEndpoint endpoint)
    {
        root = endpoint.Root;
        http=new(new SocketsHttpHandler{ AllowAutoRedirect=false,UseCookies=false,UseProxy=false,
            ConnectCallback=endpoint.Connect,
            AutomaticDecompression=DecompressionMethods.None, PooledConnectionLifetime=TimeSpan.FromMinutes(8),
            ConnectTimeout=TimeSpan.FromSeconds(5) })
        {
            DefaultRequestVersion=HttpVersion.Version20,DefaultVersionPolicy=HttpVersionPolicy.RequestVersionOrLower,
            MaxResponseContentBufferSize=65536, Timeout=TimeSpan.FromSeconds(10)
        };
    }
    public async Task<Snapshot> MeasureAsync(bool testDns,CancellationToken ct)
    {
        var watch=Stopwatch.StartNew();
        if(testDns)
        {
            // A single known, public A query for example.org. Check DNS contents as well as HTTP status.
            var wire=Convert.FromBase64String("AAABAAABAAAAAAAAB2V4YW1wbGUDb3JnAAABAAE=");
            using var data = new ByteArrayContent(wire);
            data.Headers.ContentType=new MediaTypeHeaderValue("application/dns-message");
            using var res=await http.PostAsync(Template,data,ct);
            res.EnsureSuccessStatusCode();
            var answer=await res.Content.ReadAsByteArrayAsync(ct);
            if(res.Content.Headers.ContentType?.MediaType!="application/dns-message" ||
               answer.Length<=wire.Length || (answer[2]&128)==0 || (answer[3]&15)!=0 ||
               (answer[6]|answer[7])==0 || !answer.AsSpan(12,wire.Length-12).SequenceEqual(wire.AsSpan(12)))
                throw new InvalidDataException();
            watch.Stop();
        }
        using var json=JsonDocument.Parse(await http.GetByteArrayAsync(root+"stats",ct));
        return new(json.RootElement.GetProperty("queries").GetInt64(),json.RootElement.GetProperty("bytes").GetInt64(),watch.ElapsedMilliseconds);
    }
    public async Task<bool> Seen(string nonce,CancellationToken ct)
    {
        using var json=JsonDocument.Parse(await http.GetByteArrayAsync(root+"probe/"+nonce,ct));
        return json.RootElement.GetProperty("seen").GetBoolean();
    }
    public void Dispose()=>http.Dispose();
}
