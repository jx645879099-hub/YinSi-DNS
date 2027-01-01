using Microsoft.Extensions.Caching.Memory;
using System.Buffers.Binary;
using System.Text;

namespace YinSi;

/// <summary>
/// Local, in-memory replay of complete positive address/HTTPS answers only.
/// Microsoft.Extensions.Caching.Memory (dotnet/runtime, MIT) handles bounded
/// storage, expiry and eviction. The wire checks here are specific to the relay.
/// </summary>
internal sealed class DnsAnswerCache : IDisposable
{
    const uint LimitSeconds = 300;
    const int MaxAnswer = 8192;
    const int OptBytes = 11;
    readonly object gate = new();
    readonly int capacity;
    readonly MemoryCache entries;
    readonly TimeProvider clock;
    long hits;
    bool disposed;

    sealed record Entry(byte[] Wire, int[] Ttls, uint Lifetime, long Stored);

    internal DnsAnswerCache(int capacity = 512) : this(capacity, TimeProvider.System) { }

    internal DnsAnswerCache(int capacity, TimeProvider clock)
    {
        if (capacity is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(capacity));
        this.capacity = capacity;
        this.clock = clock;
        entries = new MemoryCache(new MemoryCacheOptions
        {
            SizeLimit = capacity,
            ExpirationScanFrequency = TimeSpan.FromSeconds(15)
        });
    }

    internal int Count
    {
        get { lock (gate) return disposed ? 0 : entries.Count; }
    }
    internal long Hits { get { lock (gate) return hits; } }

    internal void Clear()
    {
        lock (gate)
        {
            if (!disposed) entries.Clear();
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            entries.Clear();
            entries.Dispose();
        }
    }

    // Exact byte identity except the transaction ID. Case, flags, type,
    // EDNS size, and padding changes cannot hit another query's entry.
    static string Key(byte[] query) => Convert.ToBase64String(query, 2, query.Length - 2);

    internal bool TryGet(byte[] query, out byte[] answer)
    {
        answer = [];
        if (query.Length is < 17 or > 4096) return false;
        lock (gate)
        {
            if (disposed || entries.Count == 0) return false;
            string key = Key(query);
            if (!entries.TryGetValue<Entry>(key, out var entry) || entry == null) return false;
            // In addition to absolute expiry, check monotonic elapsed time so
            // moving the clock backwards can never serve stale data.
            var age = clock.GetElapsedTime(entry.Stored).TotalSeconds;
            if (age < 0 || age >= entry.Lifetime)
            {
                entries.Remove(key);
                return false;
            }
            bool edns = query[11] != 0;
            answer = new byte[entry.Wire.Length + (edns ? OptBytes : 0)];
            entry.Wire.CopyTo(answer, 0);
            query.AsSpan(0, 2).CopyTo(answer);
            foreach (int pos in entry.Ttls)
            {
                var field = answer.AsSpan(pos, 4);
                uint ttl = BinaryPrimitives.ReadUInt32BigEndian(field);
                BinaryPrimitives.WriteUInt32BigEndian(field, Math.Min(ttl, LimitSeconds) - (uint)age);
            }
            if (edns)
            {
                // RFC 6891: OPT is transaction-specific. Issue a new empty
                // OPT for this local relay, never replay upstream options.
                answer[11] = 1;
                answer[^9] = 41;
                BinaryPrimitives.WriteUInt16BigEndian(answer.AsSpan(answer.Length - 8), 4096);
            }
            hits++;
            return true;
        }
    }

    internal void Put(byte[] query, byte[] answer)
    {
        if (query.Length is < 17 or > 4096 || answer.Length is < 17 or > MaxAnswer) return;
        lock (gate)
        {
            if (disposed) return;
            var entry = Parse(query, answer);
            if (entry == null) return;
            var key = Key(query);
            if (entries.Count >= capacity && !entries.TryGetValue(key, out _))
                entries.Compact(Math.Clamp(1.1 / capacity, 0.1, 1.0));
            entries.Set(key, entry, new MemoryCacheEntryOptions
            {
                Size = 1, AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(entry.Lifetime)
            });
        }
    }

    static int Word(byte[] data, int pos) => BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(pos));

    // Only basic EDNS or zero padding, never ECS, cookies, DNSSEC, extended
    // errors or any other per-request data. Unusual messages simply bypass us.
    static bool EmptyOrPadding(byte[] wire, int start, bool edns)
    {
        if (!edns) return start == wire.Length;
        if (wire.Length - start < OptBytes || wire[start] != 0 || Word(wire, start + 1) != 41 ||
            Word(wire, start + 5) != 0 || Word(wire, start + 7) != 0 ||
            Word(wire, start + 9) != wire.Length - start - OptBytes) return false;
        int cursor = start + OptBytes;
        return cursor == wire.Length || wire.Length - cursor >= 4 && Word(wire, cursor) == 12 &&
            Word(wire, cursor + 2) == wire.Length - cursor - 4 &&
            wire.AsSpan(cursor + 4).IndexOfAnyExcept((byte)0) < 0;
    }

    Entry? Parse(byte[] q, byte[] a)
    {
        if (Word(q, 0) != Word(a, 0) || (Word(q, 2) & ~0x0130) != 0 ||
            Word(q, 4) != 1 || Word(q, 6) != 0 || Word(q, 8) != 0 || Word(q, 10) > 1 ||
            (Word(a, 2) & 0xfa4f) != 0x8000 || Word(a, 4) != 1 || Word(a, 8) != 0 ||
            Word(a, 10) != Word(q, 10)) return null;
        int count = Word(a, 6);
        if (count is < 1 or > 128) return null;
        int pos = 12;
        string? owner = Name(q, ref pos, false);
        if (string.IsNullOrEmpty(owner) || pos + 4 > q.Length ||
            (owner.StartsWith("p-", StringComparison.OrdinalIgnoreCase) &&
             owner.EndsWith(".example.org", StringComparison.OrdinalIgnoreCase))) return null;
        int type = Word(q, pos);
        if (type is not (1 or 28 or 65) || Word(q, pos + 2) != 1) return null;
        bool edns = q[11] == 1;
        int end = pos + 4;
        if (!EmptyOrPadding(q, end, edns)) return null;
        pos = 12;
        if (!owner.Equals(Name(a, ref pos, false), StringComparison.OrdinalIgnoreCase) ||
            pos + 4 != end || a.Length < end || Word(a, pos) != type || Word(a, pos + 2) != 1)
            return null;

        pos = end;
        uint life = LimitSeconds;
        int[] ttls = new int[count];
        bool positive = false;
        HashSet<string>? aliases = null;
        for (int i = 0; i < count; i++)
        {
            if (!owner.Equals(Name(a, ref pos, true), StringComparison.OrdinalIgnoreCase) ||
                pos + 10 > a.Length || Word(a, pos + 2) != 1) return null;
            int recordType = Word(a, pos);
            ttls[i] = pos + 4;
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(a.AsSpan(pos + 4));
            if (ttl is 0 or > int.MaxValue) return null;
            life = Math.Min(life, ttl);
            int size = Word(a, pos + 8);
            pos += 10;
            if (pos + size > a.Length) return null;
            if (recordType == 5 && !positive)
            {
                aliases ??= new(StringComparer.OrdinalIgnoreCase) { owner };
                int after = pos + size;
                owner = Name(a, ref pos, true);
                if (string.IsNullOrEmpty(owner) || pos != after || !aliases.Add(owner)) return null;
                continue;
            }
            if (recordType != type || (type == 1 && size != 4) || (type == 28 && size != 16) ||
                (type == 65 && !Service(a, pos, size))) return null;
            positive = true;
            pos += size;
        }
        if (!positive || !EmptyOrPadding(a, pos, edns)) return null;
        byte[] wire = a[..pos]; // strips OPT and owns all stored bytes
        wire[0] = wire[1] = wire[11] = 0;
        q.AsSpan(12, end - 12).CopyTo(wire.AsSpan(12));
        return new(wire, ttls, life, clock.GetTimestamp());
    }

    static bool Service(byte[] data, int start, int size)
    {
        int end = start + size, pos = start + 2;
        if (size < 3 || Name(data, ref pos, false) == null || pos > end) return false;
        int key = -1;
        while (pos < end)
        {
            if (pos + 4 > end || Word(data, pos) <= key) return false;
            key = Word(data, pos);
            pos += 4 + Word(data, pos + 2);
        }
        return pos == end;
    }

    static string? Name(byte[] wire, ref int pos, bool compressed)
    {
        var labels = new StringBuilder();
        int cursor = pos, jumps = 0, next = -1;
        while (cursor < wire.Length)
        {
            int len = wire[cursor++];
            if (len == 0)
            {
                pos = next < 0 ? cursor : next;
                return labels.ToString();
            }
            if (len >= 192 && compressed)
            {
                if (cursor == wire.Length || ++jumps > 16) return null;
                int target = (len & 63) * 256 + wire[cursor++];
                if (target < 12 || target >= cursor - 2) return null;
                if (next < 0) next = cursor;
                cursor = target;
                continue;
            }
            if (len > 63 || cursor + len > wire.Length) return null;
            if (labels.Length > 0) labels.Append('.');
            if (labels.Length + len > 253) return null;
            for (int i = 0; i < len; i++)
            {
                char c = (char)wire[cursor++];
                if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')) return null;
                labels.Append(c);
            }
        }
        return null;
    }
}
