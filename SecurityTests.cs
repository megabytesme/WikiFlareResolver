using System.Net;
using System.Net.Sockets;
using System.Text;

public static class SecurityTests
{
    private static int checks;
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); checks++; }
    private static void Denied(Action action, string message)
    { try { action(); throw new Exception(message); } catch (DestinationDeniedException) { checks++; } }
    public static async Task Run()
    {
        var policy = new DestinationPolicy(new[] { "wikipedia.org", "xn--bcher-kva.example" });
        foreach (var input in new[] { "https://wikipedia.org/", "https://en.wikipedia.org/wiki/Main_Page", "http://wikipedia.org/a", "https://bücher.example/" })
            Check(policy.Validate(input).IsAbsoluteUri, "Legitimate URL rejected");
        foreach (var input in new[] { "https://en.mobile.wikipedia.org/", "https://wikipedia.org.evil.example/", "https://user@wikipedia.org/", "https://wikipedia.org:8443/", "file:///etc/passwd", "ftp://wikipedia.org/a", "https://wikipedia.org%2e/", "https://wikipedia.org./", "https://wikipedia.org\\@127.0.0.1/", "https://127.0.0.1/", "http://2130706433/", "http://0177.0.0.1/", "http://0x7f000001/", "https://[::ffff:127.0.0.1]/", "https://wikipedia.org/\r\nx" })
            Denied(() => policy.Validate(input), "Unsafe URL accepted: " + input);
        foreach (var ip in new[] { "0.0.0.0", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254", "192.0.2.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fc00::1", "ff02::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:7f00:1::", "2001::1", "2001:db8::1", "3fff::1" })
            Check(!PublicConnector.IsPublic(IPAddress.Parse(ip)), "Unsafe IP accepted: " + ip);
        foreach (var ip in new[] { "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8" })
            Check(PublicConnector.IsPublic(IPAddress.Parse(ip)), "Public IP rejected: " + ip);
        var resolutions = 0; var connections = 0;
        using var connected = await PublicConnector.Connect("en.wikipedia.org", 443, default,
            (_, _) => { resolutions++; return Task.FromResult(new[] { IPAddress.Parse("8.8.8.8") }); },
            (ip, _, _) => { connections++; Check(ip.Equals(IPAddress.Parse("8.8.8.8")), "Socket address changed"); return ValueTask.FromResult<Stream>(new MemoryStream()); });
        Check(resolutions == 1 && connections == 1, "DNS was not pinned to connection");
        try { await PublicConnector.Connect("en.wikipedia.org", 443, default,
            (_, _) => Task.FromResult(new[] { IPAddress.Parse("8.8.8.8"), IPAddress.Loopback }),
            (_, _, _) => throw new Exception("Mixed private DNS reached socket")); throw new Exception("Mixed DNS allowed"); }
        catch (DestinationDeniedException) { checks++; }

        var whitelist = new DomainWhitelist(); var transport = new SafeHttpTransport(whitelist);
        var session = new SessionInfo { SessionId = "test" };
        var redirects = new FixtureHandler((request, call) => call == 1 ? Redirect("/wiki/Target") : new(HttpStatusCode.OK));
        using var relative = await transport.Send("https://en.wikipedia.org/wiki/Test", session, null, false, testHandler: redirects);
        Check(redirects.Calls == 2 && relative.IsSuccessStatusCode, "Relative redirect failed");
        foreach (var target in new[] { "http://169.254.169.254/latest/meta-data/", "//evil.example/", "https://user@en.wikipedia.org/", "http://[::1]/", "https://en.wikipedia.org:8443/" })
        {
            var fake = new FixtureHandler((_, _) => Redirect(target));
            try { await transport.Send("https://en.wikipedia.org/wiki/Test", session, null, false, testHandler: fake); throw new Exception("Redirect accepted"); }
            catch (DestinationDeniedException) { Check(fake.Calls == 1, "Unsafe redirect was sent"); }
        }
        var loop = new FixtureHandler((_, _) => Redirect("/loop"));
        try { await transport.Send("https://en.wikipedia.org/loop", session, null, false, testHandler: loop); throw new Exception("Loop accepted"); }
        catch (DestinationDeniedException) { Check(loop.Calls == 11, "Redirect limit incorrect"); }
        var post = new FixtureHandler((r, n) => { if (n == 1) { Check(r.Method == HttpMethod.Post, "POST lost"); return Redirect("/after", 303); } Check(r.Method == HttpMethod.Get, "303 failed method switch"); return new(HttpStatusCode.OK); });
        using var posted = await transport.Send("https://en.wikipedia.org/form", session, new() { ["a"] = "b" }, true, testHandler: post);
        Check(posted.IsSuccessStatusCode, "POST compatibility failed");
        foreach (var target in new[] { "169.254.169.254:443", "127.0.0.1:443", "[::ffff:127.0.0.1]:443", "en.wikipedia.org:8191", "user@en.wikipedia.org:443" })
            Check((await ProxyRequest($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n", policy)).StartsWith("HTTP/1.1 403"), "Proxy bypass accepted");
        Check((await ProxyRequest("GET http://en.wikipedia.org/wiki/Fixture HTTP/1.1\r\nHost: evil.example\r\n\r\n", policy, true)).Contains("fixture-ok"), "HTTP proxy fixture failed");
        if (Environment.GetEnvironmentVariable("PUBLIC_WIKI_SMOKE") == "1")
        {
            using var publicResponse = await transport.Send("https://en.wikipedia.org/wiki/Main_Page", session, null, false);
            Check(publicResponse.IsSuccessStatusCode && (await publicResponse.Content.ReadAsStringAsync()).Contains("Wikipedia"),
                "Public wiki control failed: " + publicResponse.StatusCode);
            Console.WriteLine("PASS legitimate public Wikipedia GET through real pinned connector");
        }
        Console.WriteLine($"PASS {checks} security and compatibility assertions");
    }

    private static HttpResponseMessage Redirect(string target, int status = 302)
    { var result = new HttpResponseMessage((HttpStatusCode)status); result.Headers.Location = new Uri(target, UriKind.RelativeOrAbsolute); return result; }
    private sealed class FixtureHandler(Func<HttpRequestMessage, int, HttpResponseMessage> handle) : HttpMessageHandler
    { public int Calls; protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) => Task.FromResult(handle(request, ++Calls)); }
    private static async Task<string> ProxyRequest(string request, DestinationPolicy policy, bool legitimate = false)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        var server = Task.Run(async () => {
            using var socket = await listener.AcceptTcpClientAsync();
            await EgressProxy.Handle(socket, policy, legitimate ? async (_, _, _) => {
                // Isolated in-memory public-origin substitute; production connector is unchanged.
                var fixture = new TcpListener(IPAddress.Loopback, 0); fixture.Start();
                var fixtureTask = Task.Run(async () => { using var inbound = await fixture.AcceptTcpClientAsync(); var buf = new byte[8192]; var count = await inbound.GetStream().ReadAsync(buf); Check(Encoding.ASCII.GetString(buf, 0, count).Contains("Host: en.wikipedia.org"), "Proxy forwarded attacker Host"); await inbound.GetStream().WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nfixture-ok")); fixture.Stop(); });
                var outbound = new TcpClient(); await outbound.ConnectAsync((IPEndPoint)fixture.LocalEndpoint); return outbound.GetStream();
            } : (_, _, _) => throw new Exception("Denied proxy target reached connector"));
        });
        using var client = new TcpClient(); await client.ConnectAsync(endpoint);
        await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(request));
        using var reader = new StreamReader(client.GetStream()); var output = await reader.ReadToEndAsync();
        await server; listener.Stop(); return output;
    }
}
