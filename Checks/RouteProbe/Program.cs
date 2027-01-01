#if !LAN_PROBE
#error LAN_PROBE must disable real LAN resolution in this offline test.
#endif
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using YinSi;

// Never call Start(), Load(), Save(), Capture() or any real resolver. LAN_PROBE
// rejects all private endpoints, and both DoH handlers are entirely simulated.
static void Check(bool condition, string name)
{
    if (!condition) throw new Exception("FAIL " + name);
    Console.WriteLine("PASS " + name);
}

static byte[] Query(string name = "www.example.org", byte id = 1) =>
    Scenario.Wire(name, id);

static bool Rejected(Action action)
{
    try { action(); return false; }
    catch (Exception e) when (e is ArgumentException or InvalidDataException or JsonException) { return true; }
}

var primary = new DohEndpoint("dns1.example.org", "192.0.2.1", 8443, new string('a', 64));
var backup = new DohEndpoint("dns2.example.org", "192.0.2.2", 443, new string('b', 64));
var local = new LanRule(new string('A', 64), "192.168.20.53", ["corp.internal", "office.example.org"]);
var full = new RelayPolicy(primary, false, local, backup);
var restored = RelayPolicy.Unpack(full.Pack());
Check(restored.Stamp == full.Stamp && !restored.Cache &&
      restored.Local?.Suffixes.SequenceEqual(local.Suffixes) == true &&
      restored.Backup?.Root == backup.Root && restored.Primary.Root == primary.Root,
      "full service policy roundtrip");
Check(RelayPolicy.Unpack(full.Pack(false), primary).Stamp == full.Stamp, "user policy bound to existing primary");
Check(Rejected(() => RelayPolicy.Unpack(full.Pack(), primary)) &&
      Rejected(() => RelayPolicy.Unpack(full.Pack(false))), "reject misplaced primary");
var legacy = RelayPolicy.Unpack(primary.Pack());
Check(legacy.Primary.Root == primary.Root && legacy.Backup == null && legacy.Local == null,
      "legacy service endpoint");
Check(Rejected(() => RelayPolicy.Unpack([])) && Rejected(() => RelayPolicy.Unpack(new byte[32769])) &&
      Rejected(() => RelayPolicy.Unpack("{\"Version\":2}"u8.ToArray())) &&
      Rejected(() => RelayPolicy.Unpack("{"u8.ToArray())), "invalid policy size, version or JSON");
Check(Rejected(() => RelayPolicy.Unpack(full.Pack(false), backup)), "reject duplicate backup after deserialization");
var damaged = Encoding.UTF8.GetString(full.Pack()).Replace("192.168.20.53", "192.0.2.53");
Check(Rejected(() => RelayPolicy.Unpack(Encoding.UTF8.GetBytes(damaged))), "validate private route on load");

// Optional long-running check exercises the real 20-second clock without
// changing the OS clock or exposing production state to the test.
Task? expiry = args.Contains("--wait") ? CooldownExpiry(full) : null;
using (var run = new Scenario(new RelayPolicy(primary), [Reply.HttpError], []))
{
    var a = await run.Ask();
    Check(Code(a) == 2 && run.Trace == "P" && run.Relay.BackupAnswers == 0,
          "no backup gives SERVFAIL without another resolver");
}
using (var run = new Scenario(full, [Reply.Ok], []))
{
    Check((await run.Ask())[^1] == 1 && run.Trace == "P", "healthy primary never races backup");
}
using (var run = new Scenario(full, [Reply.HttpError, Reply.Ok], [Reply.ServFail]))
{
    Check(Code(await run.Ask()) == 2 && run.Trace == "PB" && run.Relay.BackupAnswers == 0, "both paths down");
    Check((await run.Ask())[^1] == 1 && run.Trace == "PBP", "double failure retries primary next time");
}
foreach (var (reply, code) in new[] { (Reply.NxDomain, 3), (Reply.Refused, 5) })
{
    using var run = new Scenario(full, [reply, Reply.Ok], []);
    Check(Code(await run.Ask()) == code && run.Trace == "P" && (await run.Ask())[^1] == 1 && run.Trace == "PP",
          reply + " is final, no failover or cooldown");
}
foreach (var failure in new[] { Reply.ServFail, Reply.HttpError, Reply.Timeout, Reply.TransportError,
                                Reply.WrongMime, Reply.BadId })
{
    using var run = new Scenario(full, [failure], [Reply.Ok]);
    var answer = await run.Ask();
    Check(Code(answer) == 0 && answer[^1] == 2 && run.Trace == "PB" && run.Relay.BackupAnswers == 1,
        failure + " switches to configured backup only");
}
using (var run = new Scenario(full, [Reply.ServFail, Reply.Ok], [Reply.Ok, Reply.Ok]))
{
    await run.Ask();
    Check((await run.Ask())[^1] == 2 && run.Trace == "PBB", "cooldown suppresses repeat primary attempts");
    run.Reset();
    Check((await run.Ask())[^1] == 1 && run.Trace == "PBBP", "network change resets cooldown");
}
using (var run = new Scenario(full, [Reply.ServFail, Reply.Ok, Reply.Ok], [Reply.Ok, Reply.HttpError]))
{
    await run.Ask();
    Check((await run.Ask())[^1] == 1 && run.Trace == "PBBP", "backup outage during cooldown retries primary");
    Check((await run.Ask())[^1] == 1 && run.Trace == "PBBPP", "primary remains preferred after recovery");
}
using (var run = new Scenario(full, [Reply.Timeout], []))
{
    using var timeout = new CancellationTokenSource(100);
    try { await run.Relay.ResolveAsync(Query(), false, timeout.Token); throw new Exception("cancellation ignored"); }
    catch (OperationCanceledException) { Check(run.Trace == "P", "caller cancellation never triggers failover"); }
}
using (var run = new Scenario(full, [Reply.Ok, Reply.Ok], []))
{
    await run.Ask();
    await run.Ask();
    Check(run.Trace == "PP" && run.Relay.CacheHits == 0, "cache disabled");
}
var cached = full with { Cache = true };
using (var run = new Scenario(cached, [Reply.Ok, Reply.Ok], []))
{
    await run.Ask();
    var hit = await run.Relay.ResolveAsync(Query(id:42), true, default);
    Check(hit[1] == 42 && run.Trace == "P" && run.Relay.CacheHits == 1, "UDP hits TCP cache and echoes new ID");
    run.Reset();
    await run.Ask();
    Check(run.Trace == "PP" && run.Relay.CacheHits == 0, "network invalidates cached answers");
}
using (var run = new Scenario(cached, [Reply.Pause, Reply.Ok], []))
{
    var first = run.Ask();
    await run.Paused.Task.WaitAsync(TimeSpan.FromSeconds(2));
    run.Reset();
    run.Release.TrySetResult();
    await first;
    await run.Ask();
    Check(run.Trace == "PP", "stale in-flight answer cannot populate new cache");
}
using (var run = new Scenario(cached, [Reply.Ok, Reply.Ok, Reply.Ok], []))
{
    const string probe = "p-0123456789abcdef0123456789abcdef.example.org";
    await run.Ask(probe);
    await run.Ask(probe);
    Check(run.Trace == "PP" && run.Relay.CacheHits == 0, "verification probes bypass cache");
    Check(Code(await run.Ask("corp.internal")) == 2 && Code(await run.Ask("files.Office.Example.org")) == 2 &&
          run.Trace == "PP", "unavailable LAN fails closed for apex and suffix");
    run.Reset();
    Check(Code(await run.Ask("files.corp.internal")) == 2 && run.Trace == "PP", "post-roam LAN stays private");
    Check((await run.Ask("notcorp.internal"))[^1] == 1 && run.Trace == "PPP", "match complete DNS labels only");
    byte[] bad = Query();
    bad[12] = 192;
    Check(Code(await run.Relay.ResolveAsync(bad, false, default)) == 1 && run.Trace == "PPP",
          "reject malformed question before dispatch");
}
using (var run = new Scenario(cached, [Reply.HttpError], [Reply.Ok]))
{
    await run.Ask();
    Check(Code(await run.Ask("x.corp.internal")) == 2 && run.Trace == "PB",
          "private names never reach backup during cooldown");
}
using (var run = new Scenario(cached, [Reply.Ok, Reply.ServFail, Reply.Ok], [Reply.Ok, Reply.Ok, Reply.HttpError]))
{
    await run.Ask("cached.example.org");
    await run.Ask();
    Check((await run.Ask("cached.example.org"))[^1] == 1 && run.Trace == "PPB",
          "unexpired primary answer remains available during cooldown");
    Check((await run.Ask())[^1] == 2 && run.Trace == "PPBB" && run.Relay.CacheHits == 1,
          "backup answer is never cached");
    Check((await run.Ask())[^1] == 1 && run.Trace == "PPBBBP" &&
          (await run.Ask())[^1] == 1 && run.Trace == "PPBBBP", "recovered primary can populate cache");
}
using (var run = new Scenario(cached, [Reply.HttpError, Reply.Ok], [Reply.Pause]))
{
    var first = run.Ask();
    await run.Paused.Task.WaitAsync(TimeSpan.FromSeconds(2));
    run.Reset();
    run.Release.TrySetResult();
    await first;
    Check((await run.Ask())[^1] == 1 && run.Trace == "PBP",
          "in-flight backup cannot reactivate cooldown after network change");
}
if (expiry != null) await expiry;

static int Code(byte[] reply) => reply[3] & 15;
static async Task CooldownExpiry(RelayPolicy policy)
{
    using var run = new Scenario(policy, [Reply.ServFail, Reply.Ok], [Reply.Ok]);
    await run.Ask();
    await Task.Delay(TimeSpan.FromMilliseconds(20300));
    Check((await run.Ask())[^1] == 1 && run.Trace == "PBP", "primary resumes when real cooldown expires");
}

enum Reply { Ok, NxDomain, Refused, ServFail, Timeout, HttpError, TransportError, WrongMime, BadId, Pause }

sealed class Scenario : IDisposable
{
    readonly StringBuilder trace = new();
    internal string Trace => trace.ToString();
    internal TaskCompletionSource Paused { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal DnsRelay Relay { get; }
    internal Scenario(RelayPolicy policy, Reply[] primary, Reply[] backup)
    {
        Relay = new DnsRelay(policy, factory: endpoint =>
            ReferenceEquals(endpoint, policy.Primary) ? new Fake(this, endpoint, true, primary) :
            ReferenceEquals(endpoint, policy.Backup) ? new Fake(this, endpoint, false, backup) :
            throw new Exception("unexpected resolver"));
    }
    internal Task<byte[]> Ask(string name = "www.example.org") =>
        Relay.ResolveAsync(Wire(name), false, default);
    internal void Reset() => Relay.ResetNetwork(null, EventArgs.Empty);
    public void Dispose() => Relay.Dispose();

    internal static byte[] Wire(string name, byte id = 1) =>
        [0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
         ..name.Split('.').SelectMany(x => Encoding.ASCII.GetBytes((char)x.Length + x)), 0, 0, 1, 0, 1];

    sealed class Fake(Scenario run, DohEndpoint endpoint, bool primary, Reply[] steps) : HttpMessageHandler
    {
        readonly Queue<Reply> pending = new(steps);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            const string media = "application/dns-message";
            if (request.Method != HttpMethod.Post || request.RequestUri != new Uri(endpoint.Root + "dns-query") ||
                request.Content?.Headers.ContentType?.MediaType != media ||
                !request.Headers.Accept.Any(value => value.MediaType == media))
                throw new Exception("unexpected DoH request");
            run.trace.Append(primary ? 'P' : 'B');
            if (!pending.TryDequeue(out var step)) throw new Exception("unscheduled request: " + run.Trace);
            byte[] q = await request.Content.ReadAsByteArrayAsync(ct);
            if (step == Reply.HttpError) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            if (step == Reply.TransportError) throw new HttpRequestException("simulated transport failure");
            if (step == Reply.Timeout) await Task.Delay(Timeout.Infinite, ct);
            if (step == Reply.Pause)
            {
                run.Paused.TrySetResult();
                await run.Release.Task.WaitAsync(ct);
            }
            int code = step switch { Reply.ServFail => 2, Reply.NxDomain => 3, Reply.Refused => 5, _ => 0 };
            byte[] answer = [..q];
            answer[2] = 129;
            answer[3] = (byte)(128 | code);
            if (step == Reply.BadId) answer[0] ^= 1;
            if (code == 0)
            {
                answer[7] = 1;
                answer = [..answer, 192,12, 0,1, 0,1, 0,0,0,60, 0,4, 192,0,2, (byte)(primary ? 1 : 2)];
            }
            var body = new ByteArrayContent(answer);
            body.Headers.ContentType = new MediaTypeHeaderValue(step == Reply.WrongMime ? "text/plain" : media);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = body };
        }
    }
}
