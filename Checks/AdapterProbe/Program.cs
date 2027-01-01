using System.Net;
using System.Text.Json;
using YinSi;

void Verify(bool test, string name)
{
    if(!test) throw new Exception("FAIL " + name);
    Console.WriteLine("PASS " + name);
}
bool Rejected(Action test)
{
    try { test(); return false; }
    catch (InvalidOperationException) { return true; }
}

var mock = new Fake();
var lease = AdapterDns.Capture(mock);
Verify(lease.V4 == null && lease.V6 == null, "retain DHCP, do not save leased addresses");
Verify(JsonSerializer.Deserialize<AdapterSnapshot>(JsonSerializer.Serialize(lease)) == lease, "snapshot roundtrip");
AdapterDns.Apply(lease, mock);
Verify(AdapterDns.Matches(lease, mock), "both families set");
mock.ExtraAddress = true;
Verify(!AdapterDns.Matches(lease, mock), "extra effective DNS");
mock.ExtraAddress = false;
mock.Override = true;
Verify(!AdapterDns.Matches(lease, mock), "custom encrypted DNS or profile override");
mock.Override = false;
mock.Disconnected = true;
Verify(!AdapterDns.Matches(lease, mock), "mixed, VPN or offline");
AdapterDns.Restore(lease, mock);
Verify(mock.V4 == null && mock.V6 == null, "restore original NIC even when disconnected");
mock.Disconnected = false;
AdapterDns.Apply(lease, mock);
mock.Stale = 1;
AdapterDns.Restore(lease, mock);
Verify(mock.Stale == 0 && mock.V4 == null && mock.V6 == null, "wait for effective DHCP refresh");
mock.V4 = "192.0.2.5, 192.0.2.6";
mock.V6 = "2001:db8::1234";
var manual = AdapterDns.Capture(mock);
AdapterDns.Apply(manual, mock);
AdapterDns.Restore(manual, mock);
Verify(mock.V4 == "192.0.2.5,192.0.2.6" && mock.V6 == "2001:db8::1234", "restore manual servers in order");
mock.WriteFailure6 = true;
Verify(Rejected(() => AdapterDns.Apply(manual, mock)) && AdapterDns.Capture(mock) == manual, "second family failure rolls back first");
mock.WriteFailure6 = false;
mock.V4 = "203.0.113.25";
var changes = mock.Writes;
Verify(Rejected(() => AdapterDns.Apply(manual, mock)) && mock.Writes == changes, "stale snapshot no changes");
mock.V4 = "127.0.0.1";
mock.V6 = "2001:db8::2";
Verify(Rejected(() => AdapterDns.Capture(mock)), "decline existing local resolver");
AdapterDns.Restore(manual, mock);
Verify(mock.V4 == manual.V4 && mock.V6 == "2001:db8::2", "preserve external change");
changes = mock.Writes;
AdapterDns.Restore(manual, mock);
Verify(mock.Writes == changes, "idempotent restore");
mock.V4 = "127.0.0.1,192.0.2.42";
mock.V6 = "::1";
Verify(Rejected(() => AdapterDns.Restore(manual, mock)) && mock.V4.Contains(',') && mock.V6 == manual.V6,
    "preserve mixed list, require relay while loopback remains");
mock.V6 = "::1";
mock.V4 = "127.0.0.1";
mock.WriteFailure6 = true;
Verify(Rejected(() => AdapterDns.Restore(manual, mock)) && mock.V4 == manual.V4 && mock.V6 == "::1",
    "restore failure on one family still restores the other");
changes = mock.Writes;
Verify(Rejected(() => AdapterDns.Restore(manual with { V6 = "127.0.0.1" }, mock)) && mock.Writes == changes,
    "invalid snapshot cannot write");

if (args.Contains("--inspect"))
{
    var current = AdapterDns.Capture();
    Verify(current.Id != Guid.Empty, "native read-only capture");
    Console.WriteLine($"  IPv4={(current.V4 == null ? "automatic" : "manual")} IPv6={(current.V6 == null ? "automatic" : "manual")}");
    Verify(!AdapterDns.Matches(current), "not pointing to relay");
}

sealed class Fake : AdapterDns.IAdapter
{
    readonly Guid id = Guid.NewGuid();
    public string? V4, V6;
    public bool WriteFailure6, Disconnected, ExtraAddress, Override;
    public int Writes, Stale;
    public bool EffectiveRelay(Guid target)
    {
        if (target != id) throw new InvalidOperationException("unknown");
        if (Disconnected) return false;
        if (Stale > 0) { Stale--; return true; }
        return V4 == "127.0.0.1" || V6 == "::1";
    }
    public (Guid, IPAddress[]) Single()
    {
        if(Disconnected) throw new InvalidOperationException("offline");
        var servers = new List<IPAddress>();
        if(V4 == null || ExtraAddress) servers.Add(IPAddress.Parse("192.0.2.11"));
        foreach (string? values in new[] { V4, V6 })
            if(values != null) servers.AddRange(values.Split(',').Select(a=>IPAddress.Parse(a.Trim())));
        return (id, servers.ToArray());
    }
    public string? Read(Guid target, bool v6, bool checkOverrides)
    {
        if (target != id || (checkOverrides && Override)) throw new InvalidOperationException("unknown");
        return v6 ? V6 : V4;
    }
    public void Write(Guid target, bool v6, string? value)
    {
        if (target != id || (v6 && WriteFailure6)) throw new InvalidOperationException("failed");
        if (v6) V6 = value; else V4 = value;
        Writes++;
    }
}
