using System.Net;
using System.Net.Sockets;
using System.Text;

// Only the browser bridge can reach this forward proxy. All destinations share the
// DNS-to-socket public-address check used by WikiFlareResolver's fast path.
public static class EgressProxy
{
    public static async Task Run()
    {
        var listener = new TcpListener(IPAddress.Parse(Environment.GetEnvironmentVariable("PROXY_BIND") ?? throw new InvalidOperationException("PROXY_BIND is required")), 3128);
        var control = new TcpListener(IPAddress.Parse(Environment.GetEnvironmentVariable("CONTROL_BIND") ?? throw new InvalidOperationException("CONTROL_BIND is required")), 8191);
        var domainsRaw = Environment.GetEnvironmentVariable("RESOLVER_DOMAINS")
            ?? throw new InvalidOperationException("RESOLVER_DOMAINS is required");
        var egressRaw = Environment.GetEnvironmentVariable("RESOLVER_EGRESS_DOMAINS") ?? "";
        var allDomains = DomainWhitelist.ParseDomainList(domainsRaw)
            .Concat(DomainWhitelist.ParseDomainList(egressRaw));
        var policy = new DestinationPolicy(allDomains);
        listener.Start(128); control.Start(32);
        await Task.WhenAll(Accept(listener, client => Handle(client, policy)), Accept(control, RelayControl));
    }

    private static readonly SemaphoreSlim Connections = new(64);
    private static async Task Accept(TcpListener listener, Func<TcpClient, Task> handler)
    {
        while (true)
        {
            await Connections.WaitAsync();
            var client = await listener.AcceptTcpClientAsync();
            _ = Task.Run(async () => { try { using (client) await handler(client); }
                catch (Exception ex) { Console.WriteLine($"[EGRESS] {ex.GetType().Name}"); }
                finally { Connections.Release(); } });
        }
    }

    private static async Task RelayControl(TcpClient client)
    {
        // Bind only to the controller bridge; browsers cannot use this API relay.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(150));
        using var upstream = new TcpClient();
        await upstream.ConnectAsync(Environment.GetEnvironmentVariable("BROWSER_ADDRESS") ?? throw new InvalidOperationException("BROWSER_ADDRESS is required"), 8191, timeout.Token);
        await Pipe(client.GetStream(), upstream.GetStream(), timeout.Token);
    }

    public static async Task Handle(TcpClient client, DestinationPolicy policy,
        Func<string, int, CancellationToken, ValueTask<Stream>>? connector = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(150));
        var token = timeout.Token; var stream = client.GetStream();
        try
        {
            using var headerTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            headerTimeout.CancelAfter(TimeSpan.FromSeconds(15));
            var header = await ReadHeader(stream, headerTimeout.Token);
            var lines = header.Split("\r\n"); var request = lines[0].Split(' ');
            if (request.Length != 3 || request[2] != "HTTP/1.1") throw new DestinationDeniedException("Invalid proxy request");
            var tunnel = request[0] == "CONNECT";
            if (tunnel && (!request[1].EndsWith(":443") || request[1].Contains('/')))
                throw new DestinationDeniedException("CONNECT requires HTTPS port");
            var uri = policy.Validate(tunnel ? "https://" + request[1] + "/" : request[1]);
            if (!tunnel && uri.Scheme != "http") throw new DestinationDeniedException("HTTPS requires CONNECT");
            var headers = lines.Skip(1).Where(x => x.Length != 0).ToArray();
            if (headers.Any(x => x[0] is ' ' or '\t' || !x.Contains(':')))
                throw new DestinationDeniedException("Invalid proxy headers");
            // Reject ambiguous framing. Origin credentials can be forwarded to the selected origin.
            var names = headers.Select(x => x[..x.IndexOf(':')].Trim().ToLowerInvariant()).ToArray();
            if (names.Contains("transfer-encoding") || names.Count(x => x == "content-length") > 1 ||
                names.Contains("upgrade") || names.Contains("proxy-authorization"))
                throw new DestinationDeniedException("Unsupported proxy framing");
            using var destination = await (connector ?? ((h, p, t) => PublicConnector.Connect(h, p, t)))(uri.IdnHost, uri.Port, token);
            if (tunnel) await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"), token);
            else
            {
                if (!new[] { "GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "PATCH" }.Contains(request[0]))
                    throw new DestinationDeniedException("Unsupported HTTP method");
                var forwarded = headers.Where(x => !new[] { "host", "connection", "proxy-connection", "keep-alive" }
                    .Contains(x[..x.IndexOf(':')].Trim().ToLowerInvariant()));
                var outgoing = $"{request[0]} {uri.PathAndQuery} HTTP/1.1\r\nHost: {uri.IdnHost}\r\n" +
                    string.Join("\r\n", forwarded) + "\r\nConnection: close\r\n\r\n";
                await destination.WriteAsync(Encoding.ASCII.GetBytes(outgoing), token);
            }
            await Pipe(stream, destination, token);
        }
        catch (DestinationDeniedException)
        {
            Console.WriteLine("[EGRESS] denied destination");
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), token);
        }
    }

    private static async Task<string> ReadHeader(Stream stream, CancellationToken token)
    {
        var bytes = new List<byte>(); var one = new byte[1];
        while (bytes.Count < 32768)
        {
            if (await stream.ReadAsync(one, token) == 0) throw new IOException("Incomplete header");
            bytes.Add(one[0]);
            if (bytes.Count >= 4 && bytes[^4] == 13 && bytes[^3] == 10 && bytes[^2] == 13 && bytes[^1] == 10)
                return Encoding.ASCII.GetString(bytes.ToArray());
        }
        throw new DestinationDeniedException("Header too large");
    }

    private static async Task Pipe(Stream left, Stream right, CancellationToken token)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var sending = left.CopyToAsync(right, stop.Token); var receiving = right.CopyToAsync(left, stop.Token);
        await Task.WhenAny(sending, receiving); stop.Cancel();
        try { await Task.WhenAll(sending, receiving); } catch (OperationCanceledException) { }
    }
}
