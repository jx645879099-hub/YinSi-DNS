using System.Buffers.Binary;
using System.Text;
using YinSi;

static void Check(bool value, string name)
{
    if (!value) throw new Exception("FAIL " + name);
    Console.WriteLine("PASS " + name);
}
static byte[] U16(int value) => [(byte)(value >> 8), (byte)value];
static byte[] U32(uint value) => [(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value];
static byte[] Opt(byte[] fields) => [0, 0, 41, 4, 208, 0, 0, 0, 0, ..U16(fields.Length), ..fields];
static byte[] Question(string name = "www.example.org", int type = 1, byte[]? opt = null) =>
    [17, 42, 1, 0, 0, 1, 0, 0, 0, 0, 0, (byte)(opt == null ? 0 : 1),
     ..name.Split('.').SelectMany(label => Encoding.ASCII.GetBytes((char)label.Length + label)),
     0, ..U16(type), 0, 1, ..(opt ?? [])];
static byte[] Record(uint ttl = 60, int type = 1, byte[]? data = null, int offset = 12)
{
    data ??= [192, 0, 2, 1];
    return [..U16(0xc000 | offset), ..U16(type), 0, 1, ..U32(ttl), ..U16(data.Length), ..data];
}
static byte[] Answer(byte[] q, params byte[][] records) =>
    [..q[..2], 129, 128, 0, 1, ..U16(records.Length), 0, 0, 0, 0, ..q[12..], ..records.SelectMany(r => r)];
static bool Stores(byte[] q, byte[] a)
{
    using var test = new DnsAnswerCache(1);
    test.Put(q, a);
    return test.TryGet(q, out _);
}
static uint Ttl(byte[] a, int pos) => BinaryPrimitives.ReadUInt32BigEndian(a.AsSpan(pos + 6));

var clock = new ManualClock();
using var cache = new DnsAnswerCache(2, clock);
var q = Question();
var a = Answer(q, Record(600), Record(60));
cache.Put(q, a);
var another = q.ToArray();
another[0] = 71;
another[1] = 25;
Check(cache.TryGet(another, out var answer) && answer.AsSpan(0, 2).SequenceEqual(another[..2]), "transaction ID restored");
Check(Ttl(answer, q.Length) == 300 && Ttl(answer, q.Length + 16) == 60, "bounded TTLs");
answer[^1] = 100;
a[^1] = 0;
clock.Seconds = 3;
Check(cache.TryGet(q, out answer) && answer[^1] == 1 && Ttl(answer, q.Length) == 297 &&
      Ttl(answer, q.Length + 16) == 57, "immutable snapshots, every TTL decreases");
Check(cache.Hits == 2 && cache.Count == 1, "statistics");
var other = Question("WwW.example.org");
Check(!cache.TryGet(other, out _), "exact byte key including query case");
cache.Put(other, Answer(q, Record()));
Check(cache.TryGet(other, out var fixedCase) && fixedCase.AsSpan(12, q.Length - 12).SequenceEqual(other[12..]),
    "answer question preserves incoming case");
clock.Seconds = 60;
Check(!cache.TryGet(q, out _) && cache.Count == 1, "expires at shortest TTL");
cache.Clear();
Check(cache.Count == 0 && !cache.TryGet(other, out _), "clear");
var chain = Record(2, 5, [1, 122, 192, 16]);
cache.Put(q, Answer(q, chain, Record(120, offset:q.Length + 12)));
Check(cache.TryGet(q, out _), "CNAME with final address");
clock.Seconds += 2;
Check(!cache.TryGet(q, out _), "CNAME TTL limits full response");
Check(!Stores(q, Answer(q, chain)), "CNAME without final response");
Check(!Stores(q, Answer(q, Record(0))) && !Stores(q, Answer(q, Record(uint.MaxValue))), "zero and reserved TTL");
Check(!Stores(q, Answer(q)), "NODATA");
foreach (var code in new byte[] { 2, 3, 5 })
{
    var error = Answer(q, Record());
    error[3] |= code;
    Check(!Stores(q, error), "do not cache error " + code);
}
var truncated = Answer(q, Record());
truncated[2] |= 2;
Check(!Stores(q, truncated), "truncated response");
var challenge = Question("p-ABC123.example.org");
Check(!Stores(challenge, Answer(challenge, Record())), "probe excluded");
var v6 = Question(type:28);
Check(Stores(v6, Answer(v6, Record(11, 28, new byte[16]))), "IPv6");
var https = Question(type:65);
Check(Stores(https, Answer(https, Record(50, 65, [0, 1, 0, 0, 3, 0, 2, 1, 187]))), "HTTPS records");
var pad = Opt([0, 12, 0, 1, 0]);
var eq = Question(opt:pad);
var er = Answer(q, Record());
er[11] = 1;
cache.Put(eq, [..er, ..pad]);
Check(cache.TryGet(eq, out var edns) && edns.Length == er.Length + 11 && edns[^9] == 41 && edns[^1] == 0,
    "fresh EDNS reply without upstream padding");
Check(!cache.TryGet(q, out _), "EDNS key isolation");
foreach (byte key in new byte[] { 8, 10 })
{
    var unsafeOpt = Opt([0, key, 0, 4, 0, 0, 0, 0]);
    Check(!Stores(Question(opt:unsafeOpt), [..er, ..pad]) && !Stores(eq, [..er, ..unsafeOpt]),
        "exclude sensitive EDNS option in either direction " + key);
}
var wire = Answer(q, Record());
Check(Enumerable.Range(0, wire.Length).All(i => !Stores(q, wire[..i])), "cut short in any position");
var loop = Answer(q, Record(offset:q.Length));
Check(!Stores(q, loop), "invalid compression pointer");
var mismatch = Question("abc.example.org");
Check(!Stores(mismatch, wire) && !Stores(another, wire), "mismatched answer");
using var shared = new DnsAnswerCache(8);
Parallel.For(0, 2000, i =>
{
    var key = Question($"d{i % 33}.example.org");
    if (i % 81 == 0) shared.Clear();
    shared.Put(key, Answer(key, Record()));
    if (shared.Count > 8 || shared.TryGet(key, out var reply) && !reply.SequenceEqual(Answer(key, Record())))
        throw new Exception("shared cache");
});
Check(shared.Count is >= 1 and <= 8, "concurrent traffic with capacity and clear");
using var single = new DnsAnswerCache(1);
single.Put(q, wire);
single.Put(other, Answer(other, Record()));
Check(single.Count == 1 && single.TryGet(other, out _) && !single.TryGet(q, out _), "capacity one");
shared.Dispose();
shared.Put(q, wire);
Check(!shared.TryGet(q, out _), "safe teardown");

sealed class ManualClock : TimeProvider
{
    public long Seconds;
    public override long GetTimestamp() => Seconds * TimestampFrequency;
}
