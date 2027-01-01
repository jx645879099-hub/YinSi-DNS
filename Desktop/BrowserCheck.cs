using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;

namespace YinSi;

// Temporary local test page. Neither browser logs nor visited addresses are read.
// A localhost origin with an unguessable path accepts a closed set of GETs only.
internal sealed class BrowserCheck : IDisposable
{
    private readonly string key=Guid.NewGuid().ToString("N");
    internal string Nonce {get;}=Guid.NewGuid().ToString("N");
    private readonly TcpListener server=new(IPAddress.Loopback,0);
    private readonly CancellationTokenSource life = new(TimeSpan.FromSeconds(42));
    private readonly string page,host;
    private volatile string ech="pending";
    private volatile bool seen;
    public bool Seen {get=>seen; set=>seen=value;}
    public string Ech=>ech;
    public string Url=>$"http://{host}/{key}/";
    internal BrowserCheck()
    {
        using var input=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("check.html")!);
        page=input.ReadToEnd().Replace("@@NONCE@@",Nonce);
        server.Start(6);
        host="127.0.0.1:"+((IPEndPoint)server.LocalEndpoint).Port;
        life.Token.Register(server.Stop);
        _=Run(life.Token);
    }
    async Task Run(CancellationToken ct)
    {
        using var slots = new SemaphoreSlim(6);
        try
        {
            while(!ct.IsCancellationRequested)
            {
                var client=await server.AcceptTcpClientAsync(ct);
                if (!slots.Wait(0)) { client.Dispose(); continue; }
                _=Serve(client,ct).ContinueWith(_=>{try {slots.Release();}catch(ObjectDisposedException){}},TaskScheduler.Default);
            }
        }catch(Exception e) when (e is SocketException or OperationCanceledException or ObjectDisposedException or InvalidOperationException) { }
    }
    async Task Serve(TcpClient client,CancellationToken ct)
    {
        using var conn=client;
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            var buf=new byte[8192]; int n=0;
            using var io=conn.GetStream();
            while(n<buf.Length)
            {
                int read=await io.ReadAsync(buf.AsMemory(n),limit.Token); if(read==0)return;
                n+=read;
                if(buf.AsSpan(0,n).IndexOf("\r\n\r\n"u8)>=0)break;
            }
            string[] lines=Encoding.ASCII.GetString(buf,0,n).Split("\r\n");
            string prefix="GET /"+key+"/";
            if(!lines[0].StartsWith(prefix,StringComparison.Ordinal) ||
               !lines.Any(l=>l.Equals("Host: "+host,StringComparison.OrdinalIgnoreCase)))return;
            var path=lines[0][prefix.Length..].Split(' ')[0];
            var kind="text/plain";
            string content;
            if(path==""){kind="text/html";content=page;}
            else if(path=="status") content=seen?"ok":"wait";
            else if(path is "encrypted" or "plaintext" or "unknown")
            {
                if(!lines.Any(l=>l.Equals("Sec-Fetch-Site: same-origin",StringComparison.OrdinalIgnoreCase)))return;
                ech=path;content="ok";
            }
            else return;
            var body=Encoding.UTF8.GetBytes(content);
            var header=Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {kind}; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self' https://crypto.cloudflare.com https://p-{Nonce}.example.org; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
            await io.WriteAsync(header,limit.Token);
            await io.WriteAsync(body,limit.Token);
        }catch(Exception ex) when(ex is IOException or OperationCanceledException or SocketException or ObjectDisposedException){}
    }
    public void Dispose(){life.Cancel();life.Dispose();}
}
