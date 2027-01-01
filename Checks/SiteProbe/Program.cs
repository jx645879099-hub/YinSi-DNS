using System.Net;
using System.Text.Json.Nodes;
using YinSi;
static void Check(bool condition,string label)
{
    if(!condition)throw new Exception("FAIL "+label);
    Console.WriteLine("PASS "+label);
}
Check(SiteAddress.Parse("https://www.Example.org/private/path?q=private#link")=="www.example.org","only hostname survives");
Check(SiteAddress.Parse("Example.org/path?q=anything")=="example.org","bare address");
Check(SiteAddress.Parse("bücher.de")=="xn--bcher-kva.de","IDN");
foreach(string invalid in new[]{"","https://localhost/","intranet","192.0.2.5","[::1]","10.0.0.1","private.local","example.com:1234","bad..example.com","https://user:pass@example.com","file:///tmp","ftp://example.org","https://@example.com","https://127.1","file:/host","host.onion","example.com\\foo","a.net\nb.net"})
    Check(SiteAddress.Parse(invalid)==null,"reject unsafe input");
foreach(string bad in new[]{"127.0.0.1","0.0.0.0","::1","::ffff:10.0.7.8","169.254.169.254","fc00::1","fe80::8","100.100.100.100"})
    Check(!SiteAddress.Public(IPAddress.Parse(bad)),"reject local or special-use address");
const string url="https://example.org/robots.txt";
var response=JsonNode.Parse("""{"url":"https://example.org/robots.txt","remotePort":443,"securityState":"secure","remoteIPAddress":"1.1.1.1","status":200,"securityDetails":{"protocol":"TLS 1.3"}}""")!;
Check(SiteChrome.ReadHandshake(response,url,false) is {Ech:null},"missing ECH field is unknown");
response["securityDetails"]!["encryptedClientHello"]=false;
Check(SiteChrome.ReadHandshake(response,url,false) is {Ech:false},"ECH off");
response["securityDetails"]!["encryptedClientHello"]=true;
Check(SiteChrome.ReadHandshake(response,url,true) is {Ech:true,Redirect:true},"redirect, origin only");
Check(SiteChrome.ReadHandshake(response,url+"z",false)==null,"wrong target");
response["fromDiskCache"]=true;
Check(SiteChrome.ReadHandshake(response,url,false)==null,"reject cached response");
response["fromDiskCache"]=false;response["securityState"]="insecure";
Check(SiteChrome.ReadHandshake(response,url,false)==null,"reject invalid TLS");
var adapter=Guid.NewGuid();
var ticket=new SitePrecheck("example.org",adapter,true,1000);
Check(ticket.Current("example.org",adapter,1020),"fresh DNS precheck");
Check(!ticket.Current("www.example.org",adapter,1020),"reject a different host");
Check(!ticket.Current("example.org",Guid.NewGuid(),1020),"reject a different adapter");
Check(!ticket.Current("example.org",adapter,121001),"reject expired precheck");
Check(!ticket.Current("example.org",adapter,999),"reject backwards clock");
if(!args.Contains("--live") && !args.Contains("--precheck"))return;
Check(SiteCheck.IsProtected(),"protected connection");
using var server=new Resolver();
foreach(string host in new[]{"crypto.cloudflare.com","www.cloudflare.com"})
{
    using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(65));
    var pre=await SiteCheck.Precheck(host,server,Console.WriteLine,deadline.Token);
    Check(pre.Host==host,"DNS-only precheck");
    Console.WriteLine($"{host} DNS={pre.OffersEch}");
    if(!args.Contains("--live"))continue;
    var result=await SiteCheck.Connect(host,pre,server,Console.WriteLine,deadline.Token);
    Console.WriteLine($"{host} DNS={result.OffersEch}, handshake={result.Handshake}, notice={result.Notice}");
    Check(result.Handshake?.Ech!=null,"Chrome TLS and ECH evidence");
}
