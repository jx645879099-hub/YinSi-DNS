using System.Text;
using YinSi;

static void Check(bool ok, string name)
{
    if (!ok) throw new Exception("FAIL " + name);
    Console.WriteLine("PASS " + name);
}
static byte[] Vector(byte[] bytes) => [(byte)(bytes.Length >> 8), (byte)bytes.Length, ..bytes];
static byte[] Config() =>
[
    1, 0, 32, ..Vector(Enumerable.Range(0, 32).Select(i=>(byte)i).ToArray()),
    0, 4, 0, 1, 0, 1, 0, 15, ..Encoding.ASCII.GetBytes("ech.example.org"), 0, 0
];
static byte[] Ech(byte[] content, byte version = 13) =>
    [0, 5, ..Vector(Vector([254, version, ..Vector(content)]))];
static byte[] Record(byte[] fields, int priority = 1) =>
    [192, 12, 0, 65, 0, 1, 0, 0, 0, 60, ..Vector([0, (byte)priority, 0, ..fields])];
var query = SiteDns.Question("www.example.org");
byte[] Response(params byte[][] records) =>
    [..query[..2], 129, 128, 0, 1, 0, (byte)records.Length, 0, 0, 0, 0, ..query[12..], ..records.SelectMany(x => x)];
var good = Response(Record(Ech(Config())));
Check(SiteDns.Parse(query, good) == true, "HTTPS advertisement");
Check(SiteDns.Parse(query, Response(Record([]))) == false, "service without ECH");
Check(SiteDns.Parse(query, Response(Record([]), Record(Ech(Config())))) == true, "multiple services");
Check(SiteDns.Parse(query, Response(Record([], 0), Record(Ech(Config())))) == null, "alias override");
Check(SiteDns.Parse(query, Response(Record(Ech(Config(), 12)))) == null, "unknown version");
Check(SiteDns.Parse(query, Response(Record(Ech(Config()[..^1])))) == null, "bad config length");
Check(SiteDns.Parse(query, Response(Record([0, 5, 0, 0]))) == null, "empty ECH");
Check(SiteDns.Parse(query, Response(Record([..Ech(Config()), ..Ech(Config())]))) == null, "duplicate key");
Check(SiteDns.Parse(query, Response()) == null, "no usable answer");
var nodata = Response();
nodata[9] = 1;
Check(SiteDns.Parse(query, [..nodata, 192, 12, 0, 6, 0, 1, 0, 0, 0, 1,
    0, 24, 192, 12, 192, 12, ..new byte[20]]) == false, "NODATA with SOA");
foreach (var (pos, name) in new[] { (0, "wrong transaction"), (2, "truncated"), (3, "error"),
    (14, "wrong question"), (query.Length + 1, "wrong owner") })
{
    byte[] invalid = [..good];
    invalid[pos] ^= 2;
    Check(SiteDns.Parse(query, invalid) == null, name);
}
Check(Enumerable.Range(0, good.Length).All(n => SiteDns.Parse(query, good[..n]) == null), "all truncated prefixes");
foreach (var host in new[] { "localhost", "127.0.0.1", "a.local", "a..b", "x.org/path", "::1", "a b.net" })
    Check(await SiteDns.OffersEchAsync(host, default) == null, "reject " + host);
Check(await SiteDns.OffersEchAsync("example.org", new CancellationToken(true)) == null, "cancelled");
if (args.Contains("--live"))
{
    var offered = await SiteDns.OffersEchAsync("crypto.cloudflare.com", default);
    Console.WriteLine("Local relay HTTPS advertisement = " + (offered?.ToString() ?? "unknown"));
    Check(offered.HasValue, "live HTTPS answer via loopback");
}
