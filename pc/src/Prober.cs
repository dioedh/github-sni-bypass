using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace GhsniPc;

public sealed class ProbeResult
{
    public string Name = "";
    public string Url = "";
    public bool Ok;
    public string Status = "";
    public long Ms;
    public double Kbps;
    public string Note = "";
}

public sealed class PingResult
{
    public string Ip = "";
    public bool Ok;
    public long Ms;
    public string Note = "";
}

public static class Prober
{
    private static readonly Regex IpRe = new(@"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$");

    public static HttpClient NewClient(int timeoutSec, string? socksProxy = null)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = socksProxy != null,
            ConnectTimeout = TimeSpan.FromSeconds(Math.Min(timeoutSec, 10)),
            AutomaticDecompression = DecompressionMethods.All,
            PooledConnectionLifetime = TimeSpan.FromSeconds(30),
        };
        if (socksProxy != null)
        {
            handler.Proxy = new WebProxy(socksProxy);
            handler.UseProxy = true;
        }
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(timeoutSec) };
    }

    private static string Describe(Exception ex)
    {
        if (ex is TaskCanceledException) return "超时";
        var msg = ex.Message.Replace("\r", " ").Replace("\n", " ");
        if (msg.Length > 90) msg = msg[..90];
        return $"{ex.GetType().Name}: {msg}";
    }

    /// <summary>下载并计时；measure=true 时算 KB/s（最多读 1MB）。</summary>
    public static async Task<ProbeResult> ProbeAsync(string url, int timeoutSec, bool measure, string? socksProxy = null)
    {
        var r = new ProbeResult { Name = ShortName(url), Url = url };
        var sw = Stopwatch.StartNew();
        try
        {
            using var client = NewClient(timeoutSec, socksProxy);
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.UserAgent.ParseAdd("ghsni-pc/1.0");
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
            r.Status = ((int)resp.StatusCode).ToString();
            r.Ok = resp.IsSuccessStatusCode || (int)resp.StatusCode is >= 200 and < 400;

            if (measure && resp.IsSuccessStatusCode && resp.Content.Headers.ContentLength is > 0 or null)
            {
                long bytes = 0;
                await using var s = await resp.Content.ReadAsStreamAsync();
                var buf = new byte[8192];
                int n;
                while ((n = await s.ReadAsync(buf)) > 0)
                {
                    bytes += n;
                    if (bytes > 1024 * 1024) break;
                }
                r.Note = $"读取 {bytes / 1024}KB";
                r.Kbps = bytes / 1024.0 / Math.Max(sw.Elapsed.TotalSeconds, 0.001);
            }
        }
        catch (Exception ex)
        {
            r.Ok = false;
            r.Status = "-";
            r.Note = Describe(ex);
        }
        r.Ms = sw.ElapsedMilliseconds;
        return r;
    }

    /// <summary>到指定 IP:443 做一次带 SNI 的 TLS 握手，模拟真实连接（被 RST 就会失败）。</summary>
    public static async Task<PingResult> TestCandidateAsync(string ip, string sni, int timeoutSec)
    {
        var r = new PingResult { Ip = ip };
        var sw = Stopwatch.StartNew();
        try
        {
            using var tcp = new TcpClient();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSec));
            await tcp.ConnectAsync(IPAddress.Parse(ip), 443, cts.Token);
            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = sni }, cts.Token);
            r.Ok = true;
            r.Note = ssl.SslProtocol.ToString();
        }
        catch (Exception ex)
        {
            r.Ok = false;
            r.Note = Describe(ex);
        }
        r.Ms = sw.ElapsedMilliseconds;
        return r;
    }

    /// <summary>拉 GitHub520 表，返回 "IP domain" 条目（只留 GitHub 相关域，不含 gist.github.com）。</summary>
    public static async Task<List<string>> FetchTableAsync(string url, int timeoutSec)
    {
        using var client = NewClient(timeoutSec);
        string text = await client.GetStringAsync(url);
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#")) continue;
            var tokens = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2 || !IpRe.IsMatch(tokens[0])) continue;
            string ip = tokens[0];
            foreach (var d in tokens.Skip(1))
            {
                if (!IsGithubDomain(d)) continue;
                if (d.Equals("gist.github.com", StringComparison.OrdinalIgnoreCase)) continue;
                if (!seen.Add(d)) continue;
                list.Add($"{ip} {d}");
            }
        }
        return list;
    }

    private static bool IsGithubDomain(string d)
    {
        var s = d.ToLowerInvariant();
        return s.EndsWith("github.com") || s.EndsWith("githubusercontent.com") || s.EndsWith("githubassets.com");
    }

    public static string ShortName(string url)
    {
        try
        {
            var u = new Uri(url);
            return u.Host;
        }
        catch { return url; }
    }
}
