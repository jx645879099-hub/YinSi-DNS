using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using YinSi;

// Entirely offline. Synthetic endpoints and handlers only. No account,
// service, registry, network adapter or existing pairing is consulted.
static void Check(bool ok, string name)
{
    if (!ok) throw new Exception("FAIL " + name);
    Console.WriteLine("PASS " + name);
}

static async Task<bool> Throws<T>(Func<Task> request) where T : Exception
{
    try { await request(); return false; }
    catch (T) { return true; }
}

var history = new ProbeHistory();
Check(history.Millis == null && history.Last == null && history.Rate == "暂无记录", "empty history");
history.Add(null);
Check(history.Last == null && history.Rate.EndsWith(" 0%"), "failure before any success");
history.Add(0);
var last = history.Last;
Check(history.Millis == 0 && last.HasValue && history.Rate.EndsWith(" 50%"), "zero milliseconds is success");
history.Add(null);
Check(history.Last == last && history.Millis == null && history.Rate.EndsWith(" 33%"),
    "failure clears latency but preserves time of last success");
for (int i = 0; i < 10; i++) history.Add(100 + i);
Check(history.Millis == 109 && history.Rate.Contains("10 次") && history.Rate.EndsWith(" 100%"),
    "ten successes evict old failures");
for (int i = 0; i < 7; i++) history.Add(null);
Check(history.Rate.Contains("10 次") && history.Rate.EndsWith(" 30%"), "sliding ten-probe denominator");
last = history.Last;
for (int i = 0; i < 14; i++) history.Add(null);
Check(history.Last == last && history.Rate.Contains("10 次") && history.Rate.EndsWith(" 0%"),
    "consecutive failures leave last success intact");

using (var rig = new Script(true, ("P/stats", Result.Stats)))
{
    var snapshot = await rig.Resolver.MeasureAsync(false, default);
    Check(snapshot is { HasStats:true, Millis:null, Secondary:false, Queries:11, Bytes:1024 },
        "counter-only poll has no DNS timing or DNS request");
}
using (var rig = new Script(false, ("P/dns-query", Result.Dns), ("P/stats", Result.SlowStats)))
{
    var timer = Stopwatch.StartNew();
    var snapshot = await rig.Resolver.MeasureAsync(true, default);
    Check(snapshot.Millis is >= 0 && timer.ElapsedMilliseconds - snapshot.Millis.Value >= 125,
        "latency stops before a slow stats request");
}
foreach (var response in new[] { Result.Failed, Result.BadJson, Result.MissingCounter, Result.WrongCounterType })
{
    using var rig = new Script(true, ("P/dns-query", Result.Dns), ("P/stats", response));
    var snapshot = await rig.Resolver.MeasureAsync(true, default);
    Check(snapshot is { HasStats:false, Millis:>=0, Secondary:false }, response + " stats do not erase DNS success");
}
using (var rig = new Script(true, ("P/stats", Result.Failed)))
{
    var snapshot = await rig.Resolver.MeasureAsync(false, default);
    Check(!snapshot.HasStats && snapshot.Millis == null, "missing counters alone never imply DNS status");
}
using (var rig = new Script(false, ("P/dns-query", Result.Failed)))
    Check(await Throws<HttpRequestException>(() => rig.Resolver.MeasureAsync(true, default)),
        "primary DNS failure is propagated without stats or fallback");
foreach (var response in new[] { Result.WrongMime, Result.WrongId, Result.WrongName, Result.Truncated,
                               Result.NoAnswer, Result.DnsError, Result.CutName, Result.CutData,
                               Result.WrongLength, Result.IncompleteCount, Result.WrongOwner, Result.WrongType })
{
    using var rig = new Script(false, ("P/dns-query", response));
    Check(await Throws<InvalidDataException>(() => rig.Resolver.MeasureAsync(true, default)),
        "reject invalid DNS response " + response);
}
using (var rig = new Script(false, ("P/dns-query", Result.Uncompressed), ("P/stats", Result.Stats)))
    Check((await rig.Resolver.MeasureAsync(true, default)).Millis is >= 0, "complete uncompressed A record");
using (var rig = new Script(true, ("P/dns-query", Result.Failed), ("B/dns-query", Result.Failed)))
    Check(await Throws<HttpRequestException>(() => rig.Resolver.MeasureAsync(true, default)),
        "failure of both DNS paths does not request counters");
using (var rig = new Script(true,
    ("P/dns-query", Result.SlowFailure), ("B/dns-query", Result.Dns), ("B/stats", Result.Stats),
    ("B/stats", Result.Stats), ("B/receipt", Result.Seen),
    ("B/receipt", Result.Unseen), ("P/receipt", Result.Seen),
    ("P/dns-query", Result.Dns), ("P/stats", Result.Stats), ("P/receipt", Result.Seen)))
{
    var fallback = await rig.Resolver.MeasureAsync(true, default);
    Check(fallback is { HasStats:true, Millis:>=125, Secondary:true, Queries:22, Bytes:2048 },
        "failover latency includes failed first attempt and uses backup counters");
    var next = await rig.Resolver.MeasureAsync(false, default);
    Check(next is { Millis:null, Secondary:true, Queries:22 }, "stats-only poll sticks to backup");
    Check(await rig.Receipt() == "备用服务器", "most recent backup first for receipt");
    Check(await rig.Receipt() == "主服务器", "primary receipt if backup did not see challenge");
    var restored = await rig.Resolver.MeasureAsync(true, default);
    Check(restored is { Millis:>=0, Secondary:false, Queries:11 } && await rig.Receipt() == "主服务器",
        "primary recovery switches counters and receipt order");
}
using (var rig = new Script(true, ("P/dns-query", Result.WrongId), ("B/dns-query", Result.Dns),
    ("B/stats", Result.Failed)))
{
    var snapshot = await rig.Resolver.MeasureAsync(true, default);
    Check(snapshot is { HasStats:false, Millis:>=0, Secondary:true }, "backup DNS works even without counters");
}
using (var rig = new Script(false, ("P/receipt", Result.Unseen), ("P/receipt", Result.Seen)))
    Check(await rig.Receipt() == null && await rig.Resolver.Seen(Script.Nonce, default), "single endpoint receipt");
using (var rig = new Script(true, ("P/receipt", Result.Unseen), ("B/receipt", Result.Unseen)))
    Check(!await rig.Resolver.Seen(Script.Nonce, default), "neither resolver saw the request");
using (var rig = new Script(true, ("P/receipt", Result.Failed), ("B/receipt", Result.Seen)))
    Check(await rig.Receipt() == "备用服务器", "primary unavailable, backup confirms receipt");
using (var rig = new Script(true, ("P/receipt", Result.Unseen), ("B/receipt", Result.Failed)))
    Check(await Throws<HttpRequestException>(() => rig.Receipt()), "unavailable last receipt is not a success");

foreach (var operation in new[] { "dns-query", "stats", "receipt" })
{
    using var rig = new Script(true, ("P/" + operation, Result.Wait));
    using var cancellation = new CancellationTokenSource();
    Task pending = operation == "receipt"
        ? rig.Resolver.ReceivedBy(Script.Nonce, cancellation.Token)
        : rig.Resolver.MeasureAsync(operation == "dns-query", cancellation.Token);
    await rig.Waiting.Task.WaitAsync(TimeSpan.FromSeconds(2));
    cancellation.Cancel();
    Check(await Throws<OperationCanceledException>(() => pending.WaitAsync(TimeSpan.FromSeconds(2))),
        "caller cancellation propagated without failover during " + operation);
}

enum Result { Dns, Stats, SlowStats, Failed, SlowFailure, BadJson, MissingCounter, WrongCounterType,
              Seen, Unseen, WrongMime, WrongId, WrongName, Truncated, NoAnswer, DnsError, Wait,
              CutName, CutData, WrongLength, IncompleteCount, WrongOwner, WrongType, Uncompressed }

sealed class Script : IDisposable
{
    internal const string Nonce = "0123456789abcdef0123456789abcdef";
    readonly Queue<(string Route, Result Action)> steps;
    internal Resolver Resolver { get; }
    internal TaskCompletionSource Waiting { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    string? unexpected;
    internal Script(bool backup, params (string Route, Result Action)[] plan)
    {
        steps = new(plan);
        var main = new DohEndpoint("main.example.org", "192.0.2.1", 8443, new string('a', 64));
        var alternate = new DohEndpoint("alt.example.org", "192.0.2.2", 443, new string('b', 64));
        Resolver = new Resolver(new RelayPolicy(main, Backup:backup ? alternate : null), endpoint =>
            new Handler(this, endpoint, endpoint == main ? "P" : "B"));
    }
    internal Task<string?> Receipt() => Resolver.ReceivedBy(Nonce, default);
    public void Dispose()
    {
        Resolver.Dispose();
        // /stats deliberately catches exceptions. Validate routing again here
        // so a swallowed unexpected call still fails this test.
        if (unexpected != null) throw new Exception("Unexpected action " + unexpected);
        if (steps.Count != 0) throw new Exception("Missing " + steps.Peek().Route);
    }

    sealed class Handler(Script owner, DohEndpoint endpoint, string name) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            const string media = "application/dns-message";
            var operation = request.RequestUri == new Uri(endpoint.Root + "stats") ? "stats" :
                request.RequestUri == new Uri(endpoint.Root + "probe/" + Nonce) ? "receipt" :
                request.RequestUri == new Uri(endpoint.Root + "dns-query") ? "dns-query" : "unknown";
            var route = name + "/" + operation;
            bool probe = operation == "dns-query";
            if (!owner.steps.TryDequeue(out var step) || route != step.Route ||
                request.Method != (probe ? HttpMethod.Post : HttpMethod.Get) ||
                (probe && request.Content?.Headers.ContentType?.MediaType != media))
                throw new Exception(owner.unexpected = route);
            if (step.Action == Result.Wait)
            {
                owner.Waiting.TrySetResult();
                await Task.Delay(Timeout.Infinite, ct);
            }
            if (step.Action is Result.SlowStats or Result.SlowFailure) await Task.Delay(180, ct);
            if (step.Action is Result.Failed or Result.SlowFailure)
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            if (probe)
            {
                byte[] q = await request.Content!.ReadAsByteArrayAsync(ct);
                if (!q.SequenceEqual(Convert.FromHexString("000001000001000000000000076578616D706C65036F72670000010001")))
                    throw new Exception(owner.unexpected = "unexpected DNS challenge");
                byte[] a = [..q, 192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 99];
                a[2] = 129;
                a[3] = 128;
                a[7] = 1;
                switch (step.Action)
                {
                    case Result.WrongId: a[1] ^= 1; break;
                    case Result.WrongName: a[13] ^= 1; break;
                    case Result.Truncated: a[2] |= 2; break;
                    case Result.NoAnswer: a[7] = 0; break;
                    case Result.DnsError: a[3] |= 2; break;
                    case Result.CutName: a = a[..(q.Length + 1)]; break;
                    case Result.CutData: a = a[..^1]; break;
                    case Result.WrongLength: a[^5] = 3; break;
                    case Result.IncompleteCount: a[7] = 2; break;
                    case Result.WrongOwner: a[q.Length + 1] = 20; break;
                    case Result.WrongType: a[q.Length + 3] = 28; break;
                    case Result.Uncompressed:
                        a = [..a[..q.Length], ..q[12..^4], ..a[(q.Length + 2)..]];
                        break;
                }
                var body = new ByteArrayContent(a);
                body.Headers.ContentType = new MediaTypeHeaderValue(step.Action == Result.WrongMime ? "text/html" : media);
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = body };
            }
            var json = step.Action switch
            {
                Result.Stats or Result.SlowStats => name == "P" ? """{"queries":11,"bytes":1024}""" :
                    """{"queries":22,"bytes":2048}""",
                Result.BadJson => "{",
                Result.MissingCounter => """{"queries":5}""",
                Result.WrongCounterType => """{"queries":"5","bytes":6}""",
                Result.Seen => """{"seen":true}""",
                Result.Unseen => """{"seen":false}""",
                _ => throw new Exception(owner.unexpected = "unscheduled response")
            };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
        }
    }
}
