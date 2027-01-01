using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace YinSi;

// A DNS advertisement is not proof that a browser negotiated ECH.
// One manual check issues one HTTPS RR query, with no alias lookups.
internal static class SiteDns
{
    internal static async Task<bool?> OffersEchAsync(string asciiHost, CancellationToken ct)
    {
        if (!PublicName(asciiHost) || ct.IsCancellationRequested) return null;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(9));
        var token = limit.Token;
        try
        {
            // TCP from the start avoids a second query for long ECH answers.
            using var socket = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            await socket.ConnectAsync(IPAddress.Loopback, 53, token).ConfigureAwait(false);
            using var stream = socket.GetStream();
            var question = Question(asciiHost);
            var frame = new byte[question.Length + 2];
            BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)question.Length);
            question.CopyTo(frame, 2);
            await stream.WriteAsync(frame, token).ConfigureAwait(false);
            await stream.ReadExactlyAsync(frame.AsMemory(0, 2), token).ConfigureAwait(false);
            var reply = new byte[BinaryPrimitives.ReadUInt16BigEndian(frame)];
            await stream.ReadExactlyAsync(reply, token).ConfigureAwait(false);
            return Parse(question, reply);
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException)
        {
            return null;
        }
    }

    internal static bool PublicName(string host)
    {
        if (host is not { Length: >= 3 and <= 253 } || IPAddress.TryParse(host, out _)) return false;
        var labels = host.Split('.');
        return labels.Length >= 2 && labels.All(label =>
            label.Length is > 0 and <= 63 && label[0] != '-' && label[^1] != '-' &&
            label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) &&
            labels[^1].Any(char.IsAsciiLetter) &&
            labels[^1].ToLowerInvariant() is not ("local" or "localhost" or "localdomain" or
                "internal" or "home" or "lan" or "corp" or "arpa" or "onion" or "invalid" or "test");
    }

    internal static byte[] Question(string host)
    {
        var wire = new byte[12 + host.Length + 2 + 4];
        RandomNumberGenerator.Fill(wire.AsSpan(0, 2));
        wire[2] = wire[5] = 1; // Recursion desired, one question
        int pos = 12;
        foreach (var label in host.ToLowerInvariant().Split('.'))
        {
            wire[pos++] = (byte)label.Length;
            pos += Encoding.ASCII.GetBytes(label, wire.AsSpan(pos));
        }
        wire[^3] = 65; // HTTPS
        wire[^1] = 1;  // IN
        return wire;
    }

    static void Require(bool condition)
    {
        if (!condition) throw new InvalidDataException();
    }

    // All lengths below are checked inside the enclosing wire vector.
    ref struct Reader(ReadOnlySpan<byte> bytes)
    {
        ReadOnlySpan<byte> remaining = bytes;
        public int Left => remaining.Length;
        public ReadOnlySpan<byte> Take(int n)
        {
            Require(n <= remaining.Length);
            var part = remaining[..n];
            remaining = remaining[n..];
            return part;
        }
        public int Byte() => Take(1)[0];
        public int Word() => BinaryPrimitives.ReadUInt16BigEndian(Take(2));
        public ReadOnlySpan<byte> Vector() => Take(Word());
    }

    internal static bool? Parse(byte[] query, byte[] reply)
    {
        try
        {
            var dns = new Reader(reply);
            Require(query.Length >= 17 && dns.Take(2).SequenceEqual(query.AsSpan(0, 2)));
            // QR=response, opcode=query, no truncation/reserved bit/error.
            Require((dns.Word() & 0xfa4f) == 0x8000 && dns.Word() == 1);
            int answers = dns.Word(), authority = dns.Word(), extra = dns.Word();
            Require(dns.Take(query.Length - 12).SequenceEqual(query.AsSpan(12)));
            bool offered = false, soa = false;
            for (int i = 0; i < answers + authority + extra; i++)
            {
                int offset = reply.Length - dns.Left;
                var owner = Name(reply, ref offset, true);
                dns.Take(offset - (reply.Length - dns.Left));
                int type = dns.Word(), cls = dns.Word();
                var ttl = dns.Take(4);
                var data = dns.Vector();
                if (i < answers)
                {
                    // An alias or a different owner requires another query.
                    Require(type == 65 && cls == 1 && owner.Equals(
                        Encoding.ASCII.GetString(query.AsSpan(12, query.Length - 16)),
                        StringComparison.OrdinalIgnoreCase));
                    offered |= Service(data);
                }
                else if (i < answers + authority && type == 6 && cls == 1)
                {
                    int pos = reply.Length - dns.Left - data.Length;
                    Name(reply, ref pos, true);
                    Name(reply, ref pos, true);
                    Require(pos + 20 == reply.Length - dns.Left);
                    soa = true;
                }
                else if (type == 41) Require(ttl[0] == 0 && ttl[1] == 0);
            }
            Require(dns.Left == 0 && (answers != 0 || soa));
            return offered;
        }
        catch (InvalidDataException) { return null; }
    }

    // Return the expanded length-prefixed name for unambiguous comparison.
    // Only owner/authority names may be compressed, never SVCB TargetName.
    static string Name(ReadOnlySpan<byte> message, ref int pos, bool compressed)
    {
        int cursor = pos, next = -1, jumps = 0;
        var result = new StringBuilder();
        while (true)
        {
            Require(cursor < message.Length);
            int length = message[cursor++];
            if ((length & 0xc0) == 0xc0)
            {
                Require(compressed && cursor < message.Length && ++jumps <= 16);
                int pointer = ((length & 63) << 8) | message[cursor++];
                Require(pointer >= 12 && pointer < cursor - 2);
                if (next == -1) next = cursor;
                cursor = pointer;
                continue;
            }
            Require(length <= 63 && cursor + length <= message.Length && result.Length + length < 255);
            result.Append((char)length);
            if (length == 0) break;
            result.Append(Encoding.ASCII.GetString(message.Slice(cursor, length)));
            cursor += length;
        }
        pos = next < 0 ? cursor : next;
        return result.ToString();
    }

    // RFC 9460 ServiceMode only. A mixed or AliasMode RRset is inconclusive.
    static bool Service(ReadOnlySpan<byte> data)
    {
        var service = new Reader(data);
        Require(service.Word() > 0);
        int end = 2;
        Name(data, ref end, false);
        service.Take(end - 2);
        int last = -1;
        bool ech = false, alpn = false;
        while (service.Left > 0)
        {
            int key = service.Word();
            Require(key > last && key < 65535);
            last = key;
            var value = service.Vector();
            switch (key)
            {
                case 0: throw new InvalidDataException(); // mandatory keys need client capabilities
                case 1:
                    var names = new Reader(value);
                    do { Require(!names.Take(names.Byte()).IsEmpty); } while (names.Left > 0);
                    alpn = true;
                    break;
                case 2: Require(alpn && value.IsEmpty); break;
                case 3: Require(value.Length == 2); break;
                case 4: Require(value.Length > 0 && value.Length % 4 == 0); break;
                case 5: ConfigList(value); ech = true; break;
                case 6: Require(value.Length > 0 && value.Length % 16 == 0); break;
            }
        }
        return ech;
    }

    // RFC 9848 §3 and RFC 9849 §4. Validate framing, not cryptographic
    // usability, browser support or possession of the corresponding key.
    static void ConfigList(ReadOnlySpan<byte> value)
    {
        var param = new Reader(value);
        var list = new Reader(param.Vector());
        Require(param.Left == 0);
        bool recognized = false;
        while (list.Left > 0)
        {
            int version = list.Word();
            var config = new Reader(list.Vector());
            if (version != 0xfe0d) continue;
            config.Byte(); // configuration identifier
            int kem = config.Word();
            var key = config.Vector();
            Require(kem != 0 && !key.IsEmpty && (kem != 0x20 || key.Length == 32));
            int suites = config.Vector().Length;
            Require(suites >= 4 && suites % 4 == 0);
            config.Byte(); // maximum name length
            Require(PublicName(Encoding.ASCII.GetString(config.Take(config.Byte()))));
            var extensions = new Reader(config.Vector());
            Require(config.Left == 0);
            var seen = new HashSet<int>();
            while (extensions.Left > 0)
            {
                Require(seen.Add(extensions.Word()));
                extensions.Vector();
            }
            recognized = true;
        }
        Require(recognized);
    }
}
