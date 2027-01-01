using System.Diagnostics;
using System.Text.RegularExpressions;
using YinSi;

void Check(bool pass, string context)
{
    if (!pass) throw new InvalidOperationException(context);
}

foreach (var link in new[] { "mixed", "offline" })
{
    var multi = NetworkStatus.Describe(link, "Public", "strict");
    Check(multi.DnsSafe == null && multi.LanSafe == null, "Unknown path must not report success");
}
Check(NetworkStatus.Describe("wifi", "Public", "strict") is { LanSafe: true, DnsSafe: true }, "Public + DoH");
Check(NetworkStatus.Describe("wifi", "Private", "unconfirmed") is { LanSafe: false, DnsSafe: false }, "Private + unknown template");
Check(NetworkStatus.Describe("wired", "DomainAuthenticated", "custom") is { LanSafe: null, DnsSafe: null }, "Managed interfaces");
foreach (var state in new[] { "off", "allow" })
    Check(NetworkStatus.Describe("wifi", state, "unknown") is { LanSafe: false, DnsSafe: null }, "Firewall blocked path");
Check(NetworkStatus.Describe(null, null, null) is { DnsSafe: null, LanSafe: null }, "Unobserved data");
using (var cancelled = new CancellationTokenSource())
{
    cancelled.Cancel();
    try
    {
        await NetworkStatus.InspectAsync(cancelled.Token);
        throw new InvalidOperationException("Expected cancellation");
    }
    catch (OperationCanceledException) { }
}
using (var shortRun = new CancellationTokenSource(125))
{
    try
    {
        await NetworkStatus.InspectAsync(shortRun.Token);
        throw new InvalidOperationException("Expected midflight cancellation");
    }
    catch (OperationCanceledException) { }
}

var time = Stopwatch.StartNew();
var report = await NetworkStatus.InspectAsync(CancellationToken.None);
Console.WriteLine($"Read-only helper took {time.ElapsedMilliseconds} ms");
Check(report.Adapter != "未知网络", "Could not get a local link state");
Check(!Regex.IsMatch(report.ToString(), @"https?://|\d+\.\d+\.\d+\.\d+|[0-9a-f]{1,4}:[0-9a-f]{1,4}:"),
    "Unexpected network identifiers in report");
Console.WriteLine(report);
var before = NetworkStatus.BytesTransferred();
time.Restart();
for (var i = 0; i < 32; i++) _ = NetworkStatus.BytesTransferred();
var end = NetworkStatus.BytesTransferred();
if (report.Adapter == "Wi-Fi" || report.Adapter == "有线网络")
{
    Check(before >= 0 && end >= before, "Expected monotonically increasing traffic");
}
Console.WriteLine($"Single-adapter count available = {before >= 0}. 33 calls in {time.ElapsedMilliseconds} ms");
Console.WriteLine("All local checks passed.");
