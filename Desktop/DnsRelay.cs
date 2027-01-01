using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;

namespace YinSi;

/// <summary>
/// In-memory transport for the Windows DNS client. Only the two numeric loopback
/// addresses accept traffic. No request logs. Optional cache never touches disk.
/// </summary>
internal sealed class DnsRelay : IDisposable
{
    const int MaxQuery = 4096, MaxAnswer = 65535;
    const string Media = "application/dns-message";
    readonly int port;
    readonly HttpClient primary;
    readonly HttpClient? backup;
    readonly LanDns? lan;
    DnsAnswerCache? cache;
    sealed class RouteState { internal long RetryAt; }
    RouteState route=new();
    internal long CacheHits=>Volatile.Read(ref cache)?.Hits??0;
    internal long BackupAnswers=>Interlocked.Read(ref backupAnswers);
    long backupAnswers;
    readonly object gate = new();
    readonly List<Socket> listeners = new();
    readonly CancellationTokenSource life = new();
    readonly CancellationToken stop;
    readonly SemaphoreSlim sessions = new(20, 20);
    readonly SemaphoreSlim requests = new(40, 40);
    readonly TaskCompletionSource finished = new(TaskCreationOptions.RunContinuationsAsynchronously);
    bool started, disposed;
    long queries;

    public Task Completion => finished.Task;
    public long Queries => Interlocked.Read(ref queries);

    public DnsRelay(DohEndpoint endpoint, int port = 53):this(new RelayPolicy(endpoint),port){}
    internal DnsRelay(RelayPolicy policy,int port=53,Func<DohEndpoint,HttpMessageHandler>? factory=null)
    {
        policy.Validate();
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        this.port = port;
        stop = life.Token;
        if(policy.Local!=null)lan=new LanDns(policy.Local);
        if(policy.Cache)cache=new DnsAnswerCache();
        primary=CreateClient(policy.Primary,factory);
        if(policy.Backup!=null)backup=CreateClient(policy.Backup,factory);
        NetworkChange.NetworkAddressChanged+=ResetNetwork;
        NetworkChange.NetworkAvailabilityChanged+=ResetNetwork;
    }
    internal void ResetNetwork(object? sender, EventArgs e)
    {
        lock(gate)
        {
            if(disposed)return;
            Interlocked.Exchange(ref route,new RouteState());
            // Discard in-flight inserts too. They only hold the old instance.
            if(cache!=null)Interlocked.Exchange(ref cache,new DnsAnswerCache())?.Dispose();
        }
    }
    static HttpClient CreateClient(DohEndpoint endpoint,Func<DohEndpoint,HttpMessageHandler>? factory)
    {
        var http = new HttpClient(factory?.Invoke(endpoint)??new SocketsHttpHandler {
            UseProxy = false, UseCookies = false, AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(3), PooledConnectionLifetime = TimeSpan.FromMinutes(8),
            MaxResponseHeadersLength = 16, MaxConnectionsPerServer = 4, ConnectCallback = endpoint.Connect
        }) {
            BaseAddress = new Uri(endpoint.Root), DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
            MaxResponseContentBufferSize = MaxAnswer, Timeout = TimeSpan.FromSeconds(8)
        };
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue(Media));
        return http;
    }

    public void Start()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (started) throw new InvalidOperationException("Relay is already running.");
            started = true;
            try
            {
                // Acquire all bindings before accepting any packets. If any
                // endpoint is in use the existing resolver must remain intact.
                foreach (var ip in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
                foreach (var tcp in new[] { false, true })
                {
                    var s = new Socket(ip.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
                        tcp ? ProtocolType.Tcp : ProtocolType.Udp);
                    listeners.Add(s);
                    s.ExclusiveAddressUse = true;
                    if (ip.AddressFamily == AddressFamily.InterNetworkV6) s.DualMode = false;
                    s.Bind(new IPEndPoint(ip, port));
                    if (tcp) s.Listen(20);
                }
                foreach (var s in listeners) _ = Task.Run(() => ListenAsync(s));
            }
            catch { Dispose(); throw; }
        }
    }

    async Task ListenAsync(Socket listener)
    {
        try
        {
            if (listener.SocketType == SocketType.Stream) await AcceptTcpAsync(listener);
            else await ReceiveUdpAsync(listener);
            if (!stop.IsCancellationRequested) throw new IOException("DNS listener stopped.");
        }
        catch (Exception ex)
        {
            if (!stop.IsCancellationRequested) Close(ex);
        }
    }

    static bool Local(EndPoint? peer) => peer is IPEndPoint { Port: > 0 } ip && IPAddress.IsLoopback(ip.Address);

    async Task ReceiveUdpAsync(Socket socket)
    {
        var buffer = new byte[MaxQuery + 1];
        var template = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetwork ?
            IPAddress.Any : IPAddress.IPv6Any, 0);
        while (!stop.IsCancellationRequested)
        {
            SocketReceiveFromResult packet;
            try { packet = await socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, template, stop); }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.MessageSize or
                SocketError.ConnectionReset or SocketError.ConnectionRefused) { continue; }
            if (!Local(packet.RemoteEndPoint) || packet.ReceivedBytes is < 12 or > MaxQuery ||
                (buffer[2] & 128) != 0 || !requests.Wait(0)) continue;
            _ = ReplyUdpAsync(socket, packet.RemoteEndPoint, buffer[..packet.ReceivedBytes]);
        }
    }

    async Task ReplyUdpAsync(Socket socket, EndPoint peer, byte[] query)
    {
        try
        {
            var reply = await ResolveAsync(query, true, stop);
            await socket.SendToAsync(reply, SocketFlags.None, peer, stop);
        }
        catch (Exception e) when (TransportError(e)) { }
        finally { requests.Release(); }
    }

    async Task AcceptTcpAsync(Socket listener)
    {
        while (!stop.IsCancellationRequested)
        {
            Socket socket;
            try { socket = await listener.AcceptAsync(stop); }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or
                SocketError.ConnectionAborted) { continue; }
            if (!Local(socket.RemoteEndPoint) || !sessions.Wait(0)) { socket.Dispose(); continue; }
            _ = ServeTcpAsync(socket);
        }
    }

    async Task ServeTcpAsync(Socket socket)
    {
        using var client = socket;
        try
        {
            client.NoDelay = true;
            using var io = new NetworkStream(client);
            var size = new byte[2];
            for (int count = 0; count < 128 && !stop.IsCancellationRequested; count++)
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                deadline.CancelAfter(TimeSpan.FromSeconds(18));
                var ct = deadline.Token;
                await io.ReadExactlyAsync(size, ct);
                int length = Read(size, 0);
                if (length is < 12 or > MaxQuery) return;
                var query = new byte[length];
                await io.ReadExactlyAsync(query, ct);
                if ((query[2] & 128) != 0 || !requests.Wait(0)) return;
                byte[] reply;
                try { reply = await ResolveAsync(query, false, ct); }
                finally { requests.Release(); }
                Write(size, 0, reply.Length);
                await io.WriteAsync(size, ct);
                await io.WriteAsync(reply, ct);
            }
        }
        catch (Exception e) when (TransportError(e)) { }
        finally { sessions.Release(); }
    }

    static bool TransportError(Exception e) => e is OperationCanceledException or HttpRequestException or
        IOException or SocketException or ObjectDisposedException or InvalidOperationException;

    static async Task<byte[]?> Forward(HttpClient client,byte[] query,int end,CancellationToken ct,int seconds)
    {
        try
        {
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(seconds));
            using var data=new ByteArrayContent(query);
            data.Headers.ContentType=new MediaTypeHeaderValue(Media);
            using var response=await client.PostAsync("dns-query",data,limit.Token);
            if(response.StatusCode!=HttpStatusCode.OK ||
                !string.Equals(response.Content.Headers.ContentType?.MediaType, Media, StringComparison.OrdinalIgnoreCase))
                return null;
            var wire=await response.Content.ReadAsByteArrayAsync(limit.Token);
            if(ValidAnswer(query,wire,end) && (wire[3]&15)!=2)return wire;
        }
        catch(Exception e) when(TransportError(e)){}
        return null;
    }

    // Never race requests across providers. NXDOMAIN and REFUSED are final.
    async Task<(byte[]? Answer,bool Primary)> PublicAnswer(byte[] query,int end,CancellationToken ct)
    {
        if(backup==null)return (await Forward(primary,query,end,ct,8),true);
        var state=Volatile.Read(ref route);
        bool skip=Environment.TickCount64<Interlocked.Read(ref state.RetryAt);
        if(!skip)
        {
            var answer=await Forward(primary,query,end,ct,3);
            if(answer!=null){Interlocked.Exchange(ref state.RetryAt,0);return (answer,true);}
        }
        ct.ThrowIfCancellationRequested();
        var alternate=await Forward(backup,query,end,ct,4);
        if(alternate!=null)
        {
            if(!skip)Interlocked.Exchange(ref state.RetryAt,Environment.TickCount64+20000);
            Interlocked.Increment(ref backupAnswers);
            return (alternate,false);
        }
        Interlocked.Exchange(ref state.RetryAt,0);
        ct.ThrowIfCancellationRequested();
        return (skip?await Forward(primary,query,end,ct,3):null,true);
    }

    internal async Task<byte[]> ResolveAsync(byte[] query, bool udp, CancellationToken ct)
    {
        int end=QuestionEnd(query,out int maxUdp);
        if(end==0)return Error(query,12,1);
        ct.ThrowIfCancellationRequested();
        var localCache=Volatile.Read(ref cache);
        byte[]? wire;
        if(lan?.Handles(query)==true)
        {
            wire=await lan.ResolveAsync(query,ct);
            if(wire==null || !ValidAnswer(query,wire,end))return Error(query,end,2);
        }
        else if(localCache==null || !localCache.TryGet(query,out wire))
        {
            bool fromPrimary;
            (wire,fromPrimary)=await PublicAnswer(query,end,ct);
            if(wire==null)return Error(query,end,2);
            if(fromPrimary)localCache?.Put(query,wire);
        }
        Interlocked.Increment(ref queries);
        return udp && wire.Length>maxUdp ? Truncate(wire,end,query) : wire;
    }

    static int Read(byte[] wire, int offset) => BinaryPrimitives.ReadUInt16BigEndian(wire.AsSpan(offset));
    static void Write(byte[] wire, int offset, int value) =>
        BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(offset), checked((ushort)value));

    // Mirror the VPS wire policy before sending anything, notably the ban on
    // EDNS client subnet and requests containing multiple questions or records.
    internal static int QuestionEnd(byte[] q, out int maxUdp)
    {
        maxUdp = 512;
        if (q.Length is < 17 or > MaxQuery || (Read(q, 2) & ~0x0130) != 0 ||
            Read(q, 4) != 1 || Read(q, 6) != 0 || Read(q, 8) != 0 || Read(q, 10) > 1) return 0;
        int i = 12;
        while (true)
        {
            if (i >= q.Length || i - 12 >= 255 || q[i] > 63) return 0;
            int n = q[i++];
            if (n == 0) break;
            i += n;
        }
        int end = i + 4;
        if (end > q.Length || Read(q, i + 2) != 1 || Read(q, i) is 0 or 41 or >= 249 and <= 255) return 0;
        if (Read(q, 10) == 0) return q.Length == end ? end : 0;
        if (q.Length < end + 11 || q[end] != 0 || Read(q, end + 1) != 41 ||
            Read(q, end + 5) != 0 || Read(q, end + 9) != q.Length - end - 11) return 0;
        for (i = end + 11; i < q.Length;)
        {
            if (i + 4 > q.Length || Read(q, i) == 8) return 0;
            i += 4 + Read(q, i + 2);
            if (i > q.Length) return 0;
        }
        maxUdp = Math.Clamp(Read(q, end + 3), 512, 4096);
        return end;
    }

    internal static bool ValidAnswer(byte[] q, byte[] answer, int end)
    {
        if (end < 17 || end > q.Length || answer.Length < end || answer.Length > MaxAnswer ||
            Read(q, 0) != Read(answer, 0) || (Read(answer, 2) & 0xf800) != 0x8000 ||
            Read(answer, 4) != 1 || !answer.AsSpan(end - 4, 4).SequenceEqual(q.AsSpan(end - 4, 4))) return false;
        for (int i = 12; i < end - 4; i++)
        {
            if (q[i] == answer[i]) continue;
            int folded = q[i] | 32;
            if (folded is < 'a' or > 'z' || folded != (answer[i] | 32)) return false;
        }
        return true;
    }

    static byte[] Error(byte[] q, int end, int code)
    {
        var reply = q[..end];
        Write(reply, 2, (Read(q, 2) & 0x0110) | 0x8080 | code);
        Write(reply, 4, end == 12 ? 0 : 1);
        reply.AsSpan(6, 6).Clear();
        return reply;
    }

    // Keep the question intact and invite the stub to retry over TCP.
    internal static byte[] Truncate(byte[] answer, int end, byte[] query)
    {
        bool hasOpt = Read(query, 10) == 1;
        var result = new byte[end + (hasOpt ? 11 : 0)];
        answer.AsSpan(0, end).CopyTo(result);
        Write(result, 2, (Read(result, 2) & ~0x0020) | 0x0200);
        result.AsSpan(6, 6).Clear();
        if (hasOpt)
        {
            Write(result, 10, 1);
            Write(result, end + 1, 41);
            Write(result, end + 3, 4096);
            Write(result, end + 7, Read(query, end + 7) & 0x8000);
        }
        return result;
    }

    public void Dispose() => Close(null);
    void Close(Exception? failure)
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            life.Cancel();
            foreach (var s in listeners) s.Dispose();
            NetworkChange.NetworkAddressChanged-=ResetNetwork;
            NetworkChange.NetworkAvailabilityChanged-=ResetNetwork;
            primary.Dispose();backup?.Dispose();lan?.Dispose();cache?.Dispose();
            life.Dispose();
            if (failure == null) finished.TrySetResult();
            else finished.TrySetException(failure);
        }
    }
}
