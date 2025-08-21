using Microsoft.AspNetCore.RateLimiting;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddHttpClient();
builder.Services.AddSingleton<FlareSolverrSessionManager>();
builder.Services.AddSingleton<DomainWhitelist>();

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
app.UseRateLimiter();

app.MapPost("/v1/request", async (
    HttpContext context,
    ProxyRequest request,
    FlareSolverrSessionManager sessionManager,
    DomainWhitelist whitelist) =>
{
    if (string.IsNullOrEmpty(request.Url) || !whitelist.IsAllowed(request.Url))
    {
        await Results.Json(new { error = "Domain not permitted" }, statusCode: 403).ExecuteAsync(context);
        return;
    }
    
    var uri = new Uri(request.Url);
    var domain = uri.Host.StartsWith("www.") ? uri.Host.Substring(4) : uri.Host;
    var domainLock = sessionManager.GetDomainRequestLock(domain);
    await domainLock.WaitAsync();
    try
    {
        var isPost = request.PostData != null && request.PostData.Any();
        
        var session = await sessionManager.GetSession(domain);

        var fastResponse = await sessionManager.MakeFastRequest(request.Url, session, request.PostData, isPost);

        var responseBytes = await fastResponse.Content.ReadAsByteArrayAsync();

        if (FlareSolverrSessionManager.IsCloudflareChallenge(responseBytes, fastResponse))
        {
            Console.WriteLine($"[CHALLENGE] Fast request for {request.Url} was blocked. Solving with FlareSolverr...");
            var solvedResponse = await sessionManager.FetchWithFlareSolverr(request.Url, session, request.PostData, isPost);
            await SendFinalResponse(context.Response, solvedResponse);
        }
        else
        {
            var finalResponse = new HttpResponseMessage(fastResponse.StatusCode);
            finalResponse.Content = new ByteArrayContent(responseBytes);
            foreach(var header in fastResponse.Headers.Concat(fastResponse.Content.Headers))
            {
                 if (header.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                 {
                     finalResponse.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(header.Value.First());
                 }
            }
            await SendFinalResponse(context.Response, finalResponse);
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[ERROR] Unhandled exception for {request.Url}: {ex.Message}");
        await Results.Json(new { error = "Proxy request failed", details = ex.Message }, statusCode: 500).ExecuteAsync(context);
    }
    finally
    {
        domainLock.Release();
    }
});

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

app.Run("http://0.0.0.0:8080");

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

public class DomainWhitelist
{
    private List<Regex> _patterns = new();
    private readonly string _filePath = "/app/domains.txt";

    public DomainWhitelist()
    {
        LoadPatterns();
        var watcher = new FileSystemWatcher(Path.GetDirectoryName(_filePath)!);
        watcher.Filter = Path.GetFileName(_filePath);
        watcher.Changed += (s, e) => LoadPatterns();
        watcher.EnableRaisingEvents = true;
    }

    private void LoadPatterns()
    {
        try
        {
            Console.WriteLine("[WHITELIST] Reloading domains.txt...");
            var lines = File.ReadAllLines(_filePath)
                .Select(l => l.Trim())
                .Where(l => !string.IsNullOrEmpty(l));

            _patterns = lines.Select(domain =>
                new Regex($"^https?:\\/\\/([a-z0-9-]+\\.)?{Regex.Escape(domain)}\\/", RegexOptions.IgnoreCase | RegexOptions.Compiled)
            ).ToList();
            Console.WriteLine($"[WHITELIST] Loaded {_patterns.Count} domain patterns.");
        }
        catch (Exception ex) { Console.WriteLine($"[ERROR] Could not load domains.txt: {ex.Message}"); }
    }

    public bool IsAllowed(string url) => _patterns.Any(p => p.IsMatch(url));
}

public class FlareSolverrSessionManager
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly string _flaresolverrUrl;
    private static readonly TimeSpan SessionTtl = TimeSpan.FromMinutes(10);

    private readonly ConcurrentDictionary<string, SessionInfo> _sessions = new();
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _domainRequestLocks = new();
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _sessionCreationLocks = new();

    public FlareSolverrSessionManager(IHttpClientFactory httpClientFactory, IConfiguration config)
    {
        _httpClientFactory = httpClientFactory;
        _flaresolverrUrl = config["FLARESOLVERR_URL"] ?? throw new InvalidOperationException("FLARESOLVERR_URL is required");
    }
    
    public SemaphoreSlim GetDomainRequestLock(string domain)
    {
        return _domainRequestLocks.GetOrAdd(domain, _ => new SemaphoreSlim(1, 1));
    }

    public async Task<SessionInfo> GetSession(string domain)
    {
        if (_sessions.TryGetValue(domain, out var session))
        {
            session.LastUsed = DateTime.UtcNow;
            session.TtlTimer?.Change(SessionTtl, Timeout.InfiniteTimeSpan);
            return session;
        }

        var domainLock = _sessionCreationLocks.GetOrAdd(domain, _ => new SemaphoreSlim(1, 1));
        await domainLock.WaitAsync();
        try
        {
            if (_sessions.TryGetValue(domain, out session)) return session;

            Console.WriteLine($"[SESSION] Creating new FlareSolverr session for {domain}");
            var client = _httpClientFactory.CreateClient();
            var sessionId = $"session_{domain}_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";

            var createRequest = new { cmd = "sessions.create", session = sessionId };
            var response = await client.PostAsJsonAsync($"{_flaresolverrUrl}/v1", createRequest);
            response.EnsureSuccessStatusCode();

            var newSession = new SessionInfo { SessionId = sessionId };
            newSession.TtlTimer = new Timer(_ => DestroySession(domain), null, SessionTtl, Timeout.InfiniteTimeSpan);
            _sessions[domain] = newSession;

            return newSession;
        }
        finally
        {
            domainLock.Release();
        }
    }

    public async Task<HttpResponseMessage> MakeFastRequest(string url, SessionInfo session, Dictionary<string, string>? postData, bool isPost)
    {
        var handler = new HttpClientHandler { CookieContainer = session.Cookies, AutomaticDecompression = DecompressionMethods.All };
        using var client = new HttpClient(handler);
        client.DefaultRequestHeaders.UserAgent.ParseAdd(session.UserAgent);

        if (isPost)
        {
            var content = new FormUrlEncodedContent(postData ?? new Dictionary<string, string>());
            return await client.PostAsync(url, content);
        }
        return await client.GetAsync(url);
    }
    
    public async Task<HttpResponseMessage> FetchWithFlareSolverr(string url, SessionInfo session, Dictionary<string, string>? postData, bool isPost)
    {
        var client = _httpClientFactory.CreateClient();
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
            throw new Exception($"FlareSolverr request failed: {fsResponse.Message}");
        
        var solution = fsResponse.Solution;
        
        session.UserAgent = solution.UserAgent;
        // Browser cookies belong to the final page after redirects. CookieContainer
        // still enforces the domain against that origin before storing each cookie.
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

    public static bool IsCloudflareChallenge(byte[] bodyBytes, HttpResponseMessage response)
    {
        if (response.StatusCode != HttpStatusCode.Forbidden && response.StatusCode != HttpStatusCode.ServiceUnavailable)
            return false;

        var contentType = response.Content.Headers.ContentType?.MediaType ?? "";
        if (!contentType.Equals("text/html", StringComparison.OrdinalIgnoreCase))
            return false;

        var bodyString = Encoding.UTF8.GetString(bodyBytes);
        return bodyString.Contains("challenge-running") ||
               bodyString.Contains("Just a second...") ||
               bodyString.Contains("Just a moment...") ||
               bodyString.Contains("Please stand by, while we are checking your browser...") ||
               bodyString.Contains("Checking your browser before accessing") ||
               bodyString.Contains("This process is automatic, you will be redirected to your requested content shortly.");
    }

    private async void DestroySession(string domain)
    {
        if (_sessions.TryRemove(domain, out var session))
        {
            session.TtlTimer?.Dispose();
            Console.WriteLine($"[SESSION] Destroying inactive session {session.SessionId} for {domain}");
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