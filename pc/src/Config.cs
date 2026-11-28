using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace GhsniPc;

public sealed class AppConfig
{
    /// <summary>钉定候选 IP（按实测稳定性选，这里只放能通的）。</summary>
    public List<string> Candidates { get; set; } = new()
    {
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    };

    /// <summary>交给候选 IP 钉定的域名（这些域名共用同一个 185.199.x 段）。</summary>
    public List<string> PinDomains { get; set; } = new()
    {
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "codeload.github.com",
        "avatars.githubusercontent.com",
        "camo.githubusercontent.com",
        "user-images.githubusercontent.com",
        "private-user-images.githubusercontent.com",
        "github.githubassets.com",
    };

    /// <summary>探测目标：第一条用来算 KB/s（要挑几十 KB 的小文件）。</summary>
    public List<string> ProbeUrls { get; set; } = new()
    {
        "https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE",
        "https://api.github.com/",
        "https://github.com/",
        "https://avatars.githubusercontent.com/u/1?v=4",
    };

    /// <summary>GitHub520 实时表，取主域 IP。</summary>
    public string TableUrl { get; set; } = "https://raw.hellogithub.com/hosts";

    public bool EnableTable { get; set; } = true;

    public int TimeoutSec { get; set; } = 12;

    /// <summary>本地 SOCKS 端口（ciadpi 监听）。</summary>
    public int ProxyPort { get; set; } = 1081;

    /// <summary>ciadpi 启动参数；留空为纯中继。</summary>
    public string ProxyArgs { get; set; } = "-r 1+s:4";

    /// <summary>PAC 文件服务的本地端口。</summary>
    public int PacPort { get; set; } = 8082;

    /// <summary>走代理的域名后缀（PAC 里按后缀匹配）。</summary>
    public List<string> PacSuffixes { get; set; } = new()
    {
        "github.com",
        "githubusercontent.com",
        "githubassets.com",
        "github.io",
        "github.blog",
    };

    /// <summary>走代理验证的目标。</summary>
    public List<string> ProxyProbeUrls { get; set; } = new()
    {
        "https://uploads.github.com/",
        "https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE",
        "https://api.github.com/",
        "https://github.com/",
    };

    /// <summary>ciadpi.exe 路径，留空自动查找。</summary>
    public string CiadpiPath { get; set; } = "";

    /// <summary>定时刷新间隔（分钟），默认 60。</summary>
    public int RefreshMinutes { get; set; } = 60;

    /// <summary>v3 重定向：只接管这些 GitHub 网段的 443（跟手机模块 GH_CIDRS 一致）。</summary>
    public List<string> RedirectCidrs { get; set; } = new()
    {
        "140.82.112.0/20",
        "143.55.64.0/20",
        "185.199.108.0/22",
        "192.30.252.0/22",
        "20.205.243.160/28",
        "20.201.28.151/32",
        "20.27.177.113/32",
        "20.200.245.247/32",
        "20.233.83.145/32",
        "20.26.156.215/32",
        "4.237.22.38/32",
        "20.207.73.82/32",
        "20.175.192.147/32",
        "20.199.39.232/32",
        "20.217.135.5/32",
    };

    /// <summary>被重定向的目标端口（只接管 443）。</summary>
    public int RedirectPort { get; set; } = 443;

    /// <summary>本地中继端口：重定向后由它接手，再走 SOCKS 出去。</summary>
    public int RelayPort { get; set; } = 1085;

    /// <summary>启用 PAC 前的 AutoConfigURL，用于还原。</summary>
    public string PreviousPacUrl { get; set; } = "";

    [JsonIgnore]
    public static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static AppConfig Load()
    {
        try
        {
            if (File.Exists(Paths.ConfigFile))
            {
                var cfg = JsonSerializer.Deserialize<AppConfig>(
                    File.ReadAllText(Paths.ConfigFile, Encoding.UTF8), JsonOpts);
                if (cfg != null) return cfg;
            }
        }
        catch (Exception ex)
        {
            Log.Write($"读配置失败，用默认值：{ex.Message}");
        }

        var d = new AppConfig();
        d.Save();
        return d;
    }

    public void Save()
    {
        try
        {
            Paths.EnsureDirs();
            File.WriteAllText(Paths.ConfigFile, JsonSerializer.Serialize(this, JsonOpts), new UTF8Encoding(false));
        }
        catch (Exception ex)
        {
            Log.Write($"写配置失败：{ex.Message}");
        }
    }
}
