using Microsoft.AspNetCore.RateLimiting;
using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.RateLimiting;

if (args.Contains("--egress-proxy")) { await EgressProxy.Run(); return; }
if (args.Contains("--self-test")) { await SecurityTests.Run(); return; }

var builder = WebApplication.CreateBuilder(args);
var accounts = LoadAccounts(builder.Configuration);

builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = 64 * 1024;
    var httpsEnabled = string.Equals(builder.Configuration["RESOLVER_HTTPS_ENABLED"], "true", StringComparison.OrdinalIgnoreCase);
    if (httpsEnabled)
    {
        var cert = LoadTlsCertificate(builder.Configuration);
        var httpsPort = int.TryParse(builder.Configuration["RESOLVER_HTTPS_PORT"], out var hp) ? hp : 8443;
        options.ListenAnyIP(httpsPort, listen => listen.UseHttps(cert));
        if (string.Equals(builder.Configuration["RESOLVER_HTTP_ENABLED"], "true", StringComparison.OrdinalIgnoreCase))
        {
            var httpPort = int.TryParse(builder.Configuration["RESOLVER_HTTP_PORT"], out var p) ? p : 8080;
            options.ListenAnyIP(httpPort);
        }
    }
    else
    {
        var httpPort = int.TryParse(builder.Configuration["RESOLVER_HTTP_PORT"], out var p) ? p : 8080;
        options.ListenAnyIP(httpPort);
    }
});

builder.Services.AddHttpClient();
builder.Services.AddSingleton<FlareSolverrSessionManager>();
builder.Services.AddSingleton<DomainWhitelist>();
builder.Services.AddSingleton<SafeHttpTransport>();

builder.Services.AddRateLimiter(options =>
{
    options.AddFixedWindowLimiter("burst", opt =>
    {
        opt.PermitLimit = 250;
        opt.Window = TimeSpan.FromSeconds(10);
    });
    options.RejectionStatusCode = 429;
});

var app = builder.Build();
app.Use(async (context, next) =>
{
    var supplied = SHA256.HashData(Encoding.UTF8.GetBytes(context.Request.Headers.Authorization.ToString()));
    string? matchedAccount = null;
    foreach (var entry in accounts)
    {
        if (CryptographicOperations.FixedTimeEquals(supplied, entry.Value))
            matchedAccount = entry.Key;
    }
    if (matchedAccount == null)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.Headers.WWWAuthenticate = "Basic realm=\"resolver\"";
        return;
    }
    context.Items["ResolverAccount"] = matchedAccount;
    await next();
});
app.UseRateLimiter();

var requestsInFlight = new SemaphoreSlim(4, 4);

app.MapPost("/v1/request", async (
    HttpContext context,
    ProxyRequest request,
    FlareSolverrSessionManager sessionManager,
    DomainWhitelist whitelist) =>
{
    if (!await requestsInFlight.WaitAsync(0, context.RequestAborted))
    {
        await Results.StatusCode(429).ExecuteAsync(context);
        return;
    }
    try
    {
        if (string.IsNullOrEmpty(request.Url) || !whitelist.IsAllowed(request.Url))
        {
            await Results.Json(new { error = "Domain not permitted" }, statusCode: 403).ExecuteAsync(context);
            return;
        }

        var account = (string)context.Items["ResolverAccount"]!;
        var uri = whitelist.Validate(request.Url);
        var domain = uri.Host.StartsWith("www.") ? uri.Host.Substring(4) : uri.Host;
        var domainLock = sessionManager.GetDomainRequestLock(account, domain);
        await domainLock.WaitAsync(context.RequestAborted);
        try
        {
            var isPost = request.PostData != null && request.PostData.Any();
            var session = await sessionManager.GetSession(account, domain);

            using var fastResponse = await sessionManager.MakeFastRequest(request.Url, session, request.PostData, isPost);
            var responseBytes = await fastResponse.Content.ReadAsByteArrayAsync();

            if (FlareSolverrSessionManager.IsCloudflareChallenge(responseBytes, fastResponse))
            {
                Console.WriteLine($"[CHALLENGE] Solving challenge for {domain} ({account})");
                using var solvedResponse = await sessionManager.FetchWithFlareSolverr(request.Url, session, request.PostData, isPost);
                await SendFinalResponse(context.Response, solvedResponse);
            }
            else
            {
                using var finalResponse = new HttpResponseMessage(fastResponse.StatusCode);
                finalResponse.Content = new ByteArrayContent(responseBytes);
                foreach (var header in fastResponse.Headers.Concat(fastResponse.Content.Headers))
                {
                    if (header.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                    {
                        finalResponse.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(header.Value.First());
                    }
                }
                await SendFinalResponse(context.Response, finalResponse);
            }
        }
        catch (DestinationDeniedException)
        {
            await Results.Json(new { error = "Destination not permitted" }, statusCode: 403).ExecuteAsync(context);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[ERROR] Request for {domain} ({account}) failed: {ex.GetType().Name}");
            await Results.Json(new { error = "Proxy request failed" }, statusCode: 500).ExecuteAsync(context);
        }
        finally
        {
            domainLock.Release();
        }
    }
    finally { requestsInFlight.Release(); }
}).RequireRateLimiting("burst");

static Dictionary<string, byte[]> LoadAccounts(IConfiguration config)
{
    var result = new Dictionary<string, byte[]>(StringComparer.Ordinal);
    static byte[] HashBasic(string user, string pass)
    {
        if (string.IsNullOrWhiteSpace(user) || user.Contains(':'))
            throw new InvalidOperationException("Resolver username must be non-empty and cannot contain ':'");
        if (pass.Length < 24)
            throw new InvalidOperationException("Resolver password must contain at least 24 characters");
        return SHA256.HashData(Encoding.UTF8.GetBytes("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + pass))));
    }

    var accountsFile = config["RESOLVER_ACCOUNTS_FILE"];
    if (!string.IsNullOrWhiteSpace(accountsFile))
    {
        foreach (var rawLine in File.ReadAllLines(accountsFile))
        {
            var line = rawLine.TrimEnd('\r', '\n');
            if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith('#'))
                continue;
            var sep = line.IndexOf(':');
            if (sep <= 0)
                throw new InvalidOperationException("Each line in RESOLVER_ACCOUNTS_FILE must be username:password");
            var user = line[..sep].Trim();
            var pass = line[(sep + 1)..];
            result[user] = HashBasic(user, pass);
        }
    }

    var username = config["RESOLVER_USERNAME"];
    var passwordFile = config["RESOLVER_PASSWORD_FILE"];
    if (!string.IsNullOrWhiteSpace(username) || !string.IsNullOrWhiteSpace(passwordFile))
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(passwordFile))
            throw new InvalidOperationException("Both RESOLVER_USERNAME and RESOLVER_PASSWORD_FILE are required");
        var password = File.ReadAllText(passwordFile).TrimEnd('\r', '\n');
        result[username.Trim()] = HashBasic(username.Trim(), password);
    }

    if (result.Count == 0)
        throw new InvalidOperationException("Configure RESOLVER_ACCOUNTS_FILE or RESOLVER_USERNAME and RESOLVER_PASSWORD_FILE");
    return result;
}

static X509Certificate2 LoadTlsCertificate(IConfiguration config)
{
    var pfxPath = config["RESOLVER_TLS_PFX_PATH"];
    if (!string.IsNullOrWhiteSpace(pfxPath))
    {
        var pwFile = config["RESOLVER_TLS_PFX_PASSWORD_FILE"];
        var pw = !string.IsNullOrWhiteSpace(pwFile) ? File.ReadAllText(pwFile).TrimEnd('\r', '\n') : null;
        return X509CertificateLoader.LoadPkcs12FromFile(pfxPath, pw);
    }
    var certPath = config["RESOLVER_TLS_CERT_PATH"];
    var keyPath = config["RESOLVER_TLS_KEY_PATH"];
    if (!string.IsNullOrWhiteSpace(certPath) && !string.IsNullOrWhiteSpace(keyPath))
        return X509Certificate2.CreateFromPemFile(certPath, keyPath);
    throw new InvalidOperationException("RESOLVER_TLS_CERT_PATH and RESOLVER_TLS_KEY_PATH (or RESOLVER_TLS_PFX_PATH) are required when RESOLVER_HTTPS_ENABLED=true");
}

async Task SendFinalResponse(HttpResponse httpResponse, HttpResponseMessage proxiedResponse)
{
    httpResponse.StatusCode = (int)proxiedResponse.StatusCode;
    foreach (var header in proxiedResponse.Headers.Concat(proxiedResponse.Content.Headers))
    {
        if (header.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) ||
            header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
            header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
        {
            continue;
        }
        httpResponse.Headers[header.Key] = header.Value.ToArray();
    }
    await proxiedResponse.Content.CopyToAsync(httpResponse.Body);
}

app.Run();

public class ProxyRequest
{
    public string? Url { get; set; }
    public Dictionary<string, string>? PostData { get; set; }
}

public class SessionInfo
{
    public required string SessionId { get; init; }
    public CookieContainer Cookies { get; } = new();
    public string UserAgent { get; set; } = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36";
    public DateTime LastUsed { get; set; } = DateTime.UtcNow;
    public Timer? TtlTimer { get; set; }
}

public class FlareSolverrSessionManager
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly string _flaresolverrUrl;
    private readonly SafeHttpTransport _transport;
    private readonly DomainWhitelist _whitelist;
    private readonly string _egressProxyUrl;
    private readonly int _maxSessions;
    private static readonly TimeSpan SessionTtl = TimeSpan.FromMinutes(10);

    private readonly ConcurrentDictionary<string, SessionInfo> _sessions = new();
    private readonly SemaphoreSlim[] _domainRequestLocks = Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1, 1)).ToArray();
    private readonly SemaphoreSlim _sessionCreationLock = new(1, 1);

    public FlareSolverrSessionManager(IHttpClientFactory httpClientFactory, IConfiguration config, SafeHttpTransport transport, DomainWhitelist whitelist)
    {
        _transport = transport;
        _whitelist = whitelist;
        _egressProxyUrl = config["BROWSER_PROXY_URL"] ?? throw new InvalidOperationException("BROWSER_PROXY_URL is required");
        _httpClientFactory = httpClientFactory;
        _flaresolverrUrl = config["FLARESOLVERR_URL"] ?? throw new InvalidOperationException("FLARESOLVERR_URL is required");
        _maxSessions = int.TryParse(config["RESOLVER_MAX_SESSIONS"], out var max) && max > 0 ? max : 16;
    }

    private static string SessionKey(string account, string domain) => $"{account}\0{domain}";

    private static string SanitizeAccount(string account) =>
        new string(account.Select(c => char.IsLetterOrDigit(c) || c is '_' or '-' ? c : '_').ToArray());

    public SemaphoreSlim GetDomainRequestLock(string account, string domain)
    {
        var key = SessionKey(account, domain);
        return _domainRequestLocks[(int)((uint)StringComparer.Ordinal.GetHashCode(key) % (uint)_domainRequestLocks.Length)];
    }

    public async Task<SessionInfo> GetSession(string account, string domain)
    {
        var key = SessionKey(account, domain);
        if (_sessions.TryGetValue(key, out var session))
        {
            session.LastUsed = DateTime.UtcNow;
            session.TtlTimer?.Change(SessionTtl, Timeout.InfiniteTimeSpan);
            return session;
        }

        await _sessionCreationLock.WaitAsync();
        try
        {
            if (_sessions.TryGetValue(key, out session)) return session;
            if (_sessions.Count >= _maxSessions)
            {
                var oldest = _sessions.OrderBy(kv => kv.Value.LastUsed).FirstOrDefault().Key;
                if (oldest != null) DestroySession(oldest);
            }

            Console.WriteLine($"[SESSION] Creating new FlareSolverr session for {domain} ({account})");
            var client = _httpClientFactory.CreateClient();
            var sessionId = $"session_{SanitizeAccount(account)}_{domain}_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";

            var createRequest = new { cmd = "sessions.create", session = sessionId, proxy = new { url = _egressProxyUrl } };
            var response = await client.PostAsJsonAsync($"{_flaresolverrUrl}/v1", createRequest);
            response.EnsureSuccessStatusCode();

            var newSession = new SessionInfo { SessionId = sessionId };
            newSession.TtlTimer = new Timer(_ => DestroySession(key), null, SessionTtl, Timeout.InfiniteTimeSpan);
            _sessions[key] = newSession;

            return newSession;
        }
        finally
        {
            _sessionCreationLock.Release();
        }
    }

    public async Task<HttpResponseMessage> MakeFastRequest(string url, SessionInfo session, Dictionary<string, string>? postData, bool isPost)
    {
        return await _transport.Send(url, session, postData, isPost);
    }

    public async Task<HttpResponseMessage> FetchWithFlareSolverr(string url, SessionInfo session, Dictionary<string, string>? postData, bool isPost)
    {
        var client = _httpClientFactory.CreateClient();
        client.MaxResponseContentBufferSize = 12 * 1024 * 1024;
        var payload = new Dictionary<string, object>
        {
            ["cmd"] = isPost ? "request.post" : "request.get",
            ["url"] = url,
            ["session"] = session.SessionId,
            ["maxTimeout"] = 120000
        };

        if (isPost)
        {
            string urlEncodedData = "";
            if (postData != null && postData.Any())
            {
                urlEncodedData = await new FormUrlEncodedContent(postData).ReadAsStringAsync();
            }
            payload["postData"] = urlEncodedData;
        }

        var response = await client.PostAsJsonAsync($"{_flaresolverrUrl}/v1", payload);
        response.EnsureSuccessStatusCode();

        var fsResponse = await response.Content.ReadFromJsonAsync<FlareSolverrResponse>();
        if (fsResponse?.Status != "ok" || fsResponse.Solution == null)
            throw new Exception($"FlareSolverr request failed: {fsResponse?.Message}");

        var solution = fsResponse.Solution;
        _whitelist.Validate(solution.Url ?? "");

        session.UserAgent = solution.UserAgent;
        var uri = Uri.TryCreate(solution.Url, UriKind.Absolute, out var solvedUri)
            && (solvedUri.Scheme == Uri.UriSchemeHttp || solvedUri.Scheme == Uri.UriSchemeHttps)
            ? solvedUri : new Uri(url);
        foreach (var cookie in solution.Cookies)
        {
            session.Cookies.Add(uri, new Cookie(cookie.Name, cookie.Value, cookie.Path, cookie.Domain));
        }

        var finalResponse = new HttpResponseMessage((HttpStatusCode)solution.Status);

        byte[] responseBytes;
        try
        {
            responseBytes = Convert.FromBase64String(solution.Response);
        }
        catch (FormatException)
        {
            responseBytes = Encoding.UTF8.GetBytes(solution.Response);
        }

        finalResponse.Content = new ByteArrayContent(responseBytes);

        foreach (var header in solution.Headers)
        {
            if (!finalResponse.Content.Headers.TryAddWithoutValidation(header.Key, header.Value))
            {
                finalResponse.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        return finalResponse;
    }

    private static readonly SearchValues<string> ChallengeMarkers = SearchValues.Create(
        [
            "challenge-running",
            "Just a second...",
            "Just a moment...",
            "Please stand by, while we are checking your browser...",
            "Checking your browser before accessing",
            "This process is automatic, you will be redirected to your requested content shortly."
        ],
        StringComparison.Ordinal);

    public static bool IsCloudflareChallenge(byte[] bodyBytes, HttpResponseMessage response)
    {
        if (response.StatusCode != HttpStatusCode.Forbidden && response.StatusCode != HttpStatusCode.ServiceUnavailable)
            return false;

        var contentType = response.Content.Headers.ContentType?.MediaType ?? "";
        if (!contentType.Equals("text/html", StringComparison.OrdinalIgnoreCase))
            return false;

        return Encoding.UTF8.GetString(bodyBytes).AsSpan().ContainsAny(ChallengeMarkers);
    }

    private async void DestroySession(string key)
    {
        if (_sessions.TryRemove(key, out var session))
        {
            session.TtlTimer?.Dispose();
            Console.WriteLine($"[SESSION] Destroying inactive session {session.SessionId}");
            try
            {
                var client = _httpClientFactory.CreateClient();
                var request = new { cmd = "sessions.destroy", session = session.SessionId };
                await client.PostAsJsonAsync($"{_flaresolverrUrl}/v1", request);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[WARN] Failed to cleanly destroy session {session.SessionId}: {ex.Message}");
            }
        }
    }

    private class FlareSolverrResponse { public string? Status { get; set; } public string? Message { get; set; } public FlareSolverrSolution? Solution { get; set; } }
    private class FlareSolverrSolution { public string? Url { get; set; } public string Response { get; set; } = ""; public int Status { get; set; } public Dictionary<string, string> Headers { get; set; } = new(); public List<FlareSolverrCookie> Cookies { get; set; } = new(); public string UserAgent { get; set; } = ""; }
    private class FlareSolverrCookie { public string Name { get; set; } = ""; public string Value { get; set; } = ""; public string? Domain { get; set; } public string Path { get; set; } = ""; }
}
