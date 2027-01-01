using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using YinSi;

static void Check(bool condition, string description)
{
    if (!condition) throw new Exception("FAIL " + description);
    Console.WriteLine("PASS " + description);
}
static byte[] Question(int type = 1, bool edns = false, bool root = false)
{
    byte[] q = Convert.FromHexString("a50201000001000000000000" +
        (root ? "00" : "076578416d706c65036f726700") + $"{type:x4}0001");
    if (!edns) return q;
    q[11] = 1;
    return [..q, ..Convert.FromHexString("00002904d0000080000000")];
}
static int U16(byte[] data, int at) => BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(at));
static async Task<byte[]> Udp(IPAddress addr, int port, byte[] wire)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
    using var socket = new UdpClient(addr.AddressFamily);
    socket.Connect(addr, port);
    await socket.SendAsync(wire, timeout.Token);
    return (await socket.ReceiveAsync(timeout.Token)).Buffer;
}
static async Task<byte[]> Tcp(NetworkStream io, byte[] wire)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
    byte[] frame = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)wire.Length);
    await io.WriteAsync(frame, timeout.Token);
    await io.WriteAsync(wire, timeout.Token);
    await io.ReadExactlyAsync(frame, timeout.Token);
    var answer = new byte[U16(frame, 0)];
    await io.ReadExactlyAsync(answer, timeout.Token);
    return answer;
}

try
{
    try { using var invalid = new DnsRelay(new DohEndpoint("dns.example.com","192.0.2.1",8443,new string('A',64))); throw new Exception("FAIL invalid token accepted"); }
    catch (ArgumentException) { Check(true, "invalid credential refused"); }
    byte[] sample = Question();
    int end = DnsRelay.QuestionEnd(sample, out var capacity);
    Check(end == sample.Length && capacity == 512, "uncompressed IN question");
    byte[] withOpt = Question(65, true);
    Check(DnsRelay.QuestionEnd(withOpt, out capacity) == end && capacity == 1232, "HTTPS with EDNS");
    byte[] ecs = [..withOpt, 0,8,0,4,0,1,0,0]; ecs[end+10] = 8;
    Check(DnsRelay.QuestionEnd(ecs,out _) == 0 && DnsRelay.QuestionEnd(Question(252),out _) == 0,
        "no EDNS client subnet or AXFR forwarding");
    byte[] response = sample.ToArray(); response[2]=0x81; response[15]=(byte)'a';
    Check(DnsRelay.ValidAnswer(sample,response,end),"case-insensitive question match");
    response[1]++;
    Check(!DnsRelay.ValidAnswer(sample,response,end), "transaction ID mismatch refused");
    response[1]--;response[13]++;
    Check(!DnsRelay.ValidAnswer(sample,response,end), "query name mismatch refused");
    var truncated = DnsRelay.Truncate(withOpt,end,withOpt);
    Check((truncated[2]&2) == 2 && U16(truncated,10)==1 && U16(truncated,end+1)==41 &&
        U16(truncated,end+7)==0x8000 && truncated.Length == end+11,"truncated EDNS response");
    var random = new Random(4);
    for(int i=0; i<10000; ++i)
    {
        byte[] q = new byte[random.Next(0, 500)];
        random.NextBytes(q);
        if(q.Length >= 12) sample.AsSpan(0,12).CopyTo(q);
        DnsRelay.QuestionEnd(q, out _);
    }
    Check(true,"10,000 malformed wire inputs handled");

    var ip4 = IPAddress.Loopback;
    var ip6 = IPAddress.IPv6Loopback;
    var example = new DohEndpoint("dns.example.com","192.0.2.1",8443,new string('a',64));
    var unpacked=DohEndpoint.Unpack(example.Pack());
    Check(unpacked.Root==example.Root && unpacked.Ip==example.Ip,"configuration round trip");
    foreach(string invalidHost in new[]{"", "https://dns.example.com", "dns.example.com/other", "user@dns.example.com", "192.0.2.1", "dns.example.com:8443", "dns.example.com#frag"})
    {
        try { _=new DohEndpoint(invalidHost,example.Ip,8443,new string('a',64));throw new Exception("FAIL invalid host"); }
        catch(ArgumentException){}
    }
    Check(true,"refuse non-hostname inputs");
    bool live=args.Contains("--live");
    var endpoint=live ? DohEndpoint.Load() : example;
    int port;
    using(var conflict = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream,ProtocolType.Tcp))
    {
        conflict.ExclusiveAddressUse=true;
        conflict.Bind(new IPEndPoint(ip6,0)); conflict.Listen();
        port=((IPEndPoint)conflict.LocalEndPoint!).Port;
        Check(port>1024,"ephemeral loopback-only test port");
        using var blocked = new DnsRelay(endpoint, port);
        try { blocked.Start(); throw new Exception("FAIL conflict was ignored"); }
        catch(SocketException){Check(blocked.Completion.IsCompletedSuccessfully, "bind conflict rolls back all listeners");}
    }
    if(!live)
    {
        Console.WriteLine("OFFLINE PASS. Run with --live after pairing to test your own service.");
        return 0;
    }
    using(var denied = new DnsRelay(new DohEndpoint(endpoint.Host,endpoint.Ip,endpoint.Port,Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant()), port))
    {
        denied.Start();
        var reply = await Udp(ip4,port,sample);
        Check((reply[3]&15)==2 && denied.Queries==0, "unauthorized DoH gives SERVFAIL");
    }
    using var relay = new DnsRelay(endpoint,port);
    relay.Start();
    Check(!relay.Completion.IsCompleted,"four listeners active");
    using(var oversize = new UdpClient(AddressFamily.InterNetwork))
        await oversize.SendAsync(new byte[6000],new IPEndPoint(ip4,port));
    var malformed = await Udp(ip4,port,ecs);
    Check((malformed[3]&15)==1 && relay.Queries==0,"malformed queries never sent to VPS");
    foreach(var ip in new[]{ip4, ip6})
    {
        byte[] a = await Udp(ip,port,sample);
        Check(DnsRelay.ValidAnswer(sample,a,end) && (a[3]&15)==0 && U16(a,6)>0, ip.AddressFamily+" UDP A");
        using var client = new TcpClient(ip.AddressFamily);
        await client.ConnectAsync(ip,port);
        using var io=client.GetStream();
        byte[] q6=Question(28,true);
        byte[] a6=await Tcp(io,q6);
        Check(DnsRelay.ValidAnswer(q6,a6,end) && (a6[3]&15)==0 && U16(a6,6)>0, ip.AddressFamily+" TCP AAAA EDNS");
        var https=await Tcp(io,withOpt);
        Check(DnsRelay.ValidAnswer(withOpt,https,end) && (https[3]&15)==0, ip.AddressFamily+" reused TCP HTTPS record");
    }
    byte[] k=Question(48,false,true);
    var keyReply=await Udp(ip4,port,k);
    Check(keyReply.Length<=512 && (keyReply[2]&2)!=0, "oversized DNSKEY sets TC on UDP");
    using(var client=new TcpClient(ip4.AddressFamily))
    {
        await client.ConnectAsync(ip4,port);
        var full=await Tcp(client.GetStream(),k);
        Check(full.Length>512 && (full[2]&2)==0 && U16(full,6)>0,"TCP retry returns full DNSKEY");
    }
    var many=await Task.WhenAll(Enumerable.Range(0,8).Select(i=>Udp(i%2==0?ip4:ip6,port,sample)));
    Check(many.All(a=>DnsRelay.ValidAnswer(sample,a,end) && (a[3]&15)==0) && relay.Queries==16,
        "concurrent queries and success counter");
    relay.Dispose();
    await relay.Completion.WaitAsync(TimeSpan.FromSeconds(3));
    Check(true,"clean shutdown");
    // Fault injection on our own temporary high port only. The host must see
    // a failed Completion rather than silently keeping a partial four-way bind.
    using var restart = new DnsRelay(endpoint,port);
    restart.Start();
    var sockets=(List<Socket>)typeof(DnsRelay)
        .GetField("listeners",System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
        .GetValue(restart)!;
    Check(sockets.Count==4 && sockets.All(s=>s.LocalEndPoint is IPEndPoint p
        && (p.Address.Equals(ip4)||p.Address.Equals(ip6)) && p.Port==port && s.ExclusiveAddressUse),
        "immediate restart, all sockets exclusively bound to loopback");
    sockets[0].Dispose();
    try { await restart.Completion.WaitAsync(TimeSpan.FromSeconds(3)); }
    catch(Exception) when(restart.Completion.IsFaulted) {}
    Check(restart.Completion.IsFaulted && sockets.All(s=>s.SafeHandle.IsClosed),
        "listener failure reaches host and closes remaining listeners");
    return 0;
}
catch(Exception e)
{
    Console.Error.WriteLine(e.Message.StartsWith("FAIL ") ? e.Message : "Probe failed: "+e.GetType().Name);
    return 1;
}
