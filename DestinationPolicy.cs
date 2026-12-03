using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

public sealed class DestinationDeniedException(string message) : Exception(message);

public sealed class DomainWhitelist
{
    private readonly DestinationPolicy _policy;

    public DomainWhitelist()
    {
        var raw = Environment.GetEnvironmentVariable("RESOLVER_DOMAINS");
        if (!string.IsNullOrWhiteSpace(raw))
        {
            _policy = new DestinationPolicy(ParseDomainList(raw));
            return;
        }
        var file = Environment.GetEnvironmentVariable("DOMAINS_FILE");
        if (!string.IsNullOrWhiteSpace(file) && File.Exists(file))
        {
            _policy = new DestinationPolicy(File.ReadAllLines(file));
            return;
        }
        throw new DestinationDeniedException("Destination policy unavailable");
    }

    public static IEnumerable<string> ParseDomainList(string raw) =>
        raw.Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
           .Where(d => d.Length > 0 && !d.StartsWith('#'));

    public bool IsAllowed(string url) { try { Validate(url); return true; } catch (DestinationDeniedException) { return false; } }
    public Uri Validate(string url) => _policy.Validate(url);
}

public sealed class DestinationPolicy
{
    private readonly FrozenSet<string> _domains;
    public DestinationPolicy(IEnumerable<string> domains) => _domains = domains
        .Select(d => d.Trim()).Where(d => d.Length != 0 && !d.StartsWith('#'))
        .Select(CanonicalHost).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public Uri Validate(string input)
    {
        if (string.IsNullOrWhiteSpace(input) || input.Any(c => char.IsControl(c) || c == '\\') ||
            !Uri.TryCreate(input, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || uri.UserInfo.Length != 0 ||
            !uri.IsDefaultPort || uri.HostNameType != UriHostNameType.Dns)
            throw new DestinationDeniedException("Destination not permitted");
        var host = CanonicalHost(uri.IdnHost);
        var separator = host.IndexOf('.');
        if (!_domains.Contains(host) && (separator < 0 || !_domains.Contains(host[(separator + 1)..])))
            throw new DestinationDeniedException("Destination not permitted");
        return new UriBuilder(uri) { Host = host, Fragment = "" }.Uri;
    }

    public static string CanonicalHost(string input)
    {
        try
        {
            if (input.EndsWith('.') || input.Contains('%') || input.Contains(':') || input.Length > 253)
                throw new ArgumentException();
            var host = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(input).ToLowerInvariant();
            if (Uri.CheckHostName(host) != UriHostNameType.Dns || !host.Contains('.') ||
                host.Split('.').Any(x => x.Length is 0 or > 63 || x.StartsWith('-') || x.EndsWith('-')))
                throw new ArgumentException();
            return host;
        }
        catch (ArgumentException) { throw new DestinationDeniedException("Invalid destination host"); }
    }
}

public static class PublicConnector
{
    // Fail closed on special-purpose ranges, including IPv4 translation/tunneling forms.
    private static readonly (IPAddress Network, int Prefix)[] Denied = new[] {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"
    }.Select(s => { var parts = s.Split('/'); return (IPAddress.Parse(parts[0]), int.Parse(parts[1])); }).ToArray();

    public static bool IsPublic(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetworkV6 &&
            (address.ScopeId != 0 || (bytes[0] & 0xe0) != 0x20)) return false; // Global unicast only.
        return !Denied.Any(range => InPrefix(address, range.Network, range.Prefix));
    }

    private static bool InPrefix(IPAddress address, IPAddress network, int prefix)
    {
        var bytes = address.GetAddressBytes(); var net = network.GetAddressBytes();
        if (bytes.Length != net.Length) return false;
        for (var bit = 0; bit < prefix; bit++)
            if ((bytes[bit / 8] & (1 << (7 - bit % 8))) != (net[bit / 8] & (1 << (7 - bit % 8)))) return false;
        return true;
    }

    public static async ValueTask<Stream> Connect(string host, int port, CancellationToken token,
        Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null,
        Func<IPAddress, int, CancellationToken, ValueTask<Stream>>? connect = null)
    {
        var addresses = await (resolve ?? ((h, t) => Dns.GetHostAddressesAsync(h, t)))(host, token);
        if (addresses.Length == 0 || addresses.Any(a => !IsPublic(a)))
            throw new DestinationDeniedException("Destination DNS contains a non-public address");
        Exception? failure = null;
        foreach (var address in addresses)
        {
            try
            {
                if (connect != null) return await connect(address, port, token);
                var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                try { await socket.ConnectAsync(new IPEndPoint(address, port), token); return new NetworkStream(socket, true); }
                catch { socket.Dispose(); throw; }
            }
            catch (SocketException ex) { failure = ex; }
        }
        throw new HttpRequestException("Public destination connection failed", failure);
    }
}

public sealed class SafeHttpTransport(DomainWhitelist whitelist)
{
    public async Task<HttpResponseMessage> Send(string input, SessionInfo session,
        Dictionary<string, string>? data, bool post, CancellationToken token = default,
        HttpMessageHandler? testHandler = null)
    {
        var uri = whitelist.Validate(input);
        var handler = testHandler ?? new SocketsHttpHandler {
            AllowAutoRedirect = false, UseProxy = false, CookieContainer = session.Cookies,
            AutomaticDecompression = DecompressionMethods.All,
            ConnectCallback = (context, ct) => PublicConnector.Connect(context.DnsEndPoint.Host, context.DnsEndPoint.Port, ct)
        };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(120), MaxResponseContentBufferSize = 8 * 1024 * 1024 };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(session.UserAgent);
        for (var redirects = 0; redirects <= 10; redirects++)
        {
            using var request = new HttpRequestMessage(post ? HttpMethod.Post : HttpMethod.Get, uri);
            if (post) request.Content = new FormUrlEncodedContent(data ?? new());
            var response = await client.SendAsync(request, token);
            if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308) || response.Headers.Location == null)
                return response;
            var status = (int)response.StatusCode; var location = response.Headers.Location;
            response.Dispose();
            if (redirects == 10) throw new DestinationDeniedException("Redirect limit exceeded");
            uri = whitelist.Validate(new Uri(uri, location).AbsoluteUri);
            if (status == 303 || (post && status is 301 or 302)) post = false;
        }
        throw new DestinationDeniedException("Redirect limit exceeded");
    }
}
