using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using YinSi;

static void Check(bool ok, string what)
{
    if(!ok) throw new Exception("FAIL "+what);
    Console.WriteLine("PASS "+what);
}

var id=new string('A',64);
var rule=new LanRule(id,"10.1.2.53",["acme.internal","office.example.com"]);
if(args.Contains("--inspect"))
{
    var read=LanDns.NetworkId();
    Check(read is {Length:64} && read == await Task.Run(LanDns.NetworkId), "stable profile with no names disclosed");
    string? uiRead=null;
    var ui = new Thread(()=>uiRead=LanDns.NetworkId());
    ui.SetApartmentState(ApartmentState.STA);
    ui.Start();
    Check(ui.Join(TimeSpan.FromSeconds(5)) && uiRead==read, "STA and MTA see the same profile");
    var parsed=LanDns.Capture(" 10.10.9.53 "," Acme.internal.，ACME.internal \n Office.Example.Com ");
    Check(parsed.Network==read && parsed.Suffixes.SequenceEqual(rule.Suffixes), "capture trims, normalizes and deduplicates");
}

static byte[] Query(params string[] labels)
{
    List<byte> query = [0x1b,0xcd,1,0,0,1,0,0,0,0,0,0];
    foreach(string label in labels)
    {
        query.Add((byte)label.Length);
        query.AddRange(Encoding.ASCII.GetBytes(label));
    }
    query.AddRange([0,0,1,0,1]);
    return query.ToArray();
}

static bool Rejected(LanRule candidate)
{
    try {using var service=new LanDns(candidate);return false;}
    catch(ArgumentException) {return true;}
}

var badAddress=new[]{"127.0.0.1","0.0.0.0","255.255.255.255","8.8.8.8","169.254.1.2",
    "192.168.1.255","192.168.0.0","10.46","10.1.2.3:53","224.0.0.251","172.32.1.1","::1","10.01.1.9"};
Check(badAddress.All(ip=>Rejected(rule with{Server=ip})), "deny non-private, reserved and ambiguous addresses");
var badSuffix=new[]{"com","com.cn","uk","co.uk","github.io","example.com","*.acme.internal","http://acme.internal",
    "acme.internal/","-bad.internal","bad..internal","10.0.0.1","a.example.arpa","a.b.invalid","foo..","a..b.com",
    "a--.internal",new string('a',64)+".internal","acme.local.."};
Check(badSuffix.All(s=>Rejected(rule with{Suffixes=[s]})), "deny broad, malformed and non-DNS suffixes");
Check(Rejected(rule with{Network=""}) && Rejected(rule with {Suffixes=[]}), "reject missing profile and empty list");
var sample=Query("test","acme","internal");
using(var closed=new LanDns(rule))
{
    Check(closed.Handles(sample) && closed.Handles(Query("ACmE","Internal")) &&
        closed.Handles(Query("_http","_tcp","Office","eXample","COM")), "case-insensitive names, apex and SRV prefixes");
    Check(!closed.Handles(Query("badacme","internal")) && !closed.Handles(Query("acme","internal","com"))
        && !closed.Handles(Query("acme.internal")) && !closed.Handles(Query("public","example","com")),
        "wire label boundaries");
    Check(LanDns.Matches(rule,"EXAMPLE.ACME.INTERNAL.") && LanDns.Matches(rule,"office.example.com") &&
        !LanDns.Matches(rule,"badacme.internal") && !LanDns.Matches(rule,"acme.internal.example.com"), "site check boundaries");
    var malformed=sample.ToArray(); malformed[12]=192;
    Check(!closed.Handles(malformed) && !closed.Handles(sample[..^1]) && !closed.Handles([]), "malformed questions rejected");
    var generator=new Random(120);
    for(int i=0;i<10000;i++)
    {
        byte[] f=new byte[generator.Next(17,302)];
        generator.NextBytes(f); f[2]=1;f[4]=0;f[5]=1;
        closed.Handles(f);
    }
    Check(true,"10,000 parser fuzz inputs");
}

using var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
int port=((IPEndPoint)udp.Client.LocalEndPoint!).Port;
using var tcp=new TcpListener(IPAddress.Loopback,port);
tcp.Start();
using var timer=new CancellationTokenSource(TimeSpan.FromSeconds(10));
var ct=timer.Token;
string? link=null;
using var lan=new LanDns(rule,port,()=>link);
Check(lan.Handles(sample) && await lan.ResolveAsync(sample,ct)==null,"offline internal names remain claimed");
link=new string('B',64);
Check(lan.Handles(sample) && await lan.ResolveAsync(sample,ct)==null,"changed network fails closed");
link=id;
Check(await lan.ResolveAsync(Query("example","com"),ct)==null,"never forward public queries to local DNS");
Check(await lan.ResolveAsync(sample,new CancellationToken(true))==null && udp.Available==0, "cancelled before send");
async Task<byte[]> Answer(bool truncate=false,bool wrongId=false)
{
    var req=await udp.ReceiveAsync(ct);
    byte[] wire=req.Buffer;
    Check(wire.AsSpan(2).SequenceEqual(sample.AsSpan(2)), "wire question passed unchanged");
    wire[2]=(byte)(truncate?0x83:0x81);
    if(wrongId)wire[0]^=1;
    await udp.SendAsync(wire,req.RemoteEndPoint,ct);
    return wire;
}
var pending=lan.ResolveAsync(sample,ct);
await Answer();
var answer=await pending;
Check(answer!=null && answer[0]==sample[0] && answer[1]==sample[1] && answer[2]==0x81,"UDP success and original ID restored");
pending=lan.ResolveAsync(sample,ct);
await Answer(wrongId:true);
Check(await pending==null,"reject wrong transaction ID");
pending=lan.ResolveAsync(sample,ct);
await Answer(truncate:true);
using(var client=await tcp.AcceptTcpClientAsync(ct))
{
    var stream=client.GetStream();
    byte[] size=new byte[2];
    await stream.ReadExactlyAsync(size,ct);
    byte[] req=new byte[BinaryPrimitives.ReadUInt16BigEndian(size)];
    await stream.ReadExactlyAsync(req,ct);
    req[2]=0x81;
    await stream.WriteAsync(size,ct);
    await stream.WriteAsync(req,ct);
    var full=await pending;
    Check(full!=null && full.SequenceEqual(answer!),"UDP truncation retries same resolver via TCP");
}
pending=lan.ResolveAsync(sample,ct);
var last=await udp.ReceiveAsync(ct);
link=null;
last.Buffer[2]=0x81;
await udp.SendAsync(last.Buffer,last.RemoteEndPoint,ct);
Check(await pending==null && lan.Handles(sample),"changed network discards in-flight response");

link=id;
lan.Dispose();
lan.Dispose();
Check(await lan.ResolveAsync(sample,ct)==null && udp.Available==0 && lan.Handles(sample),
      "shutdown is idempotent and disables forwarding without dropping match");
