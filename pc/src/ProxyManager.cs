using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace GhsniPc;

/// <summary>本地 SOCKS（ciadpi）+ PAC 系统代理的开关管理，全部可逆。</summary>
public static class ProxyManager
{
    private static Process? _ciadpi;
    private static HttpListener? _listener;
    private static AppConfig? _cfg;

    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string PacValue = "AutoConfigURL";

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
    private const int INTERNET_OPTION_REFRESH = 37;

    public static bool IsRunning
    {
        get
        {
            try
            {
                if (_cfg == null) return false;
                using var c = new TcpClient();
                var t = c.ConnectAsync("127.0.0.1", _cfg.ProxyPort);
                return t.Wait(600);
            }
            catch { return false; }
        }
    }

    public static string ResolveCiadpi(AppConfig cfg)
    {
        if (!string.IsNullOrWhiteSpace(cfg.CiadpiPath) && File.Exists(cfg.CiadpiPath)) return cfg.CiadpiPath;

        var dir = AppContext.BaseDirectory;
        foreach (var p in new[]
                 {
                     Path.Combine(dir, "ciadpi.exe"),
                     Path.Combine(dir, "vendor", "ciadpi.exe"),
                     Path.Combine(Paths.Root, "ciadpi.exe"),
                 })
        {
            if (File.Exists(p)) return p;
        }
        return "";
    }

    public static bool Start(AppConfig cfg)
    {
        _cfg = cfg;
        if (IsRunning) return true;

        string exe = ResolveCiadpi(cfg);
        if (exe.Length == 0)
        {
            Log.Write("找不到 ciadpi.exe（放在 exe 同目录或 vendor 子目录）");
            return false;
        }

        var args = new List<string> { "-i", "127.0.0.1", "-p", cfg.ProxyPort.ToString() };
        if (!string.IsNullOrWhiteSpace(cfg.ProxyArgs))
            args.AddRange(SplitArgs(cfg.ProxyArgs));

        try
        {
            _ciadpi = Process.Start(new ProcessStartInfo
            {
                FileName = exe,
                Arguments = string.Join(' ', args),
                UseShellExecute = false,
                CreateNoWindow = true,
            });

            for (int i = 0; i < 20; i++)
            {
                Thread.Sleep(100);
                if (IsRunning) break;
            }

            if (IsRunning)
            {
                Log.Write($"ciadpi 已启动：127.0.0.1:{cfg.ProxyPort}（参数 {cfg.ProxyArgs}）");
                return true;
            }
            Log.Write("ciadpi 启动后端口没起来");
            return false;
        }
        catch (Exception ex)
        {
            Log.Write($"启动 ciadpi 失败：{ex.Message}");
            return false;
        }
    }

    public static void Stop()
    {
        try
        {
            if (_ciadpi is { HasExited: false })
            {
                _ciadpi.Kill(true);
                _ciadpi.WaitForExit(3000);
            }
        }
        catch { }
        _ciadpi = null;

        // 兜底：把同目录的残留 ciadpi 一起收掉（比如上次是别的进程拉起来的）
        try
        {
            var mine = ResolveCiadpi(AppConfig.Load());
            foreach (var p in System.Diagnostics.Process.GetProcessesByName("ciadpi"))
            {
                try
                {
                    var path = p.MainModule?.FileName;
                    if (path != null && string.Equals(System.IO.Path.GetFullPath(path), System.IO.Path.GetFullPath(mine), StringComparison.OrdinalIgnoreCase))
                        p.Kill(true);
                }
                catch { }
            }
        }
        catch { }

        Log.Write("ciadpi 已停止");
    }

    private static IEnumerable<string> SplitArgs(string s) =>
        s.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    public static string PacText(AppConfig cfg)
    {
        var suffixes = string.Join(", ", cfg.PacSuffixes.Select(s => $"\"{s}\""));
        return $$"""
function FindProxyForURL(url, host) {
  var P = "SOCKS5 127.0.0.1:{{cfg.ProxyPort}}; DIRECT";
  var s = [{{suffixes}}];
  host = host.toLowerCase();
  for (var i = 0; i < s.length; i++) {
    var d = s[i];
    if (host === d || (host.length > d.length &&
        host.substring(host.length - d.length - 1) === "." + d)) return P;
  }
  return "DIRECT";
}
""";
    }

    public static string PacUrl(AppConfig cfg) => $"http://127.0.0.1:{cfg.PacPort}/proxy.pac";

    /// <summary>起本地 PAC 服务（只监听 127.0.0.1）。</summary>
    public static bool StartPacServer(AppConfig cfg)
    {
        _cfg = cfg;
        if (_listener != null) return true;
        try
        {
            _listener = new HttpListener();
            _listener.Prefixes.Add($"http://127.0.0.1:{cfg.PacPort}/");
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (_listener != null && _listener.IsListening)
                {
                    try
                    {
                        var ctx = await _listener.GetContextAsync();
                        var text = PacText(_cfg!);
                        var bytes = System.Text.Encoding.UTF8.GetBytes(text);
                        ctx.Response.ContentType = "application/x-ns-proxy-autoconfig";
                        ctx.Response.ContentLength64 = bytes.Length;
                        await ctx.Response.OutputStream.WriteAsync(bytes);
                        ctx.Response.Close();
                    }
                    catch { }
                }
            });
            Log.Write($"PAC 服务已启动：{PacUrl(cfg)}");
            return true;
        }
        catch (Exception ex)
        {
            Log.Write($"PAC 服务启动失败（端口 {cfg.PacPort}）：{ex.Message}");
            _listener = null;
            return false;
        }
    }

    public static void StopPacServer()
    {
        try { _listener?.Stop(); _listener?.Close(); } catch { }
        _listener = null;
    }

    public static string CurrentPacUrl()
    {
        using var k = Registry.CurrentUser.OpenSubKey(RegPath);
        return k?.GetValue(PacValue) as string ?? "";
    }

    /// <summary>PAC 备用方案：写成文件，用 file:// 交给系统（HTTP 服务起不来时用）。</summary>
    public static string WritePacFile(AppConfig cfg)
    {
        Paths.EnsureDirs();
        string path = Path.Combine(Paths.Root, "ghsni.pac");
        File.WriteAllText(path, PacText(cfg), new System.Text.UTF8Encoding(false));
        Log.Write($"PAC 已写到文件：{path}");
        return "file:///" + path.Replace('\\', '/');
    }

    public static bool EnablePac(AppConfig cfg)
    {
        cfg.PreviousPacUrl = CurrentPacUrl();
        cfg.Save();
        string url = StartPacServer(cfg) ? PacUrl(cfg) : WritePacFile(cfg);
        SetPacUrl(url);
        Log.Write($"系统 PAC 已启用：{url}（原值 {(cfg.PreviousPacUrl.Length == 0 ? "空" : cfg.PreviousPacUrl)}）");
        return true;
    }

    /// <summary>当前系统 PAC 是否就是本工具启用的那个（HTTP 或 file 两种形态）。</summary>
    public static bool IsPacEnabled(AppConfig cfg)
    {
        var cur = CurrentPacUrl();
        if (cur.Length == 0) return false;
        return cur == PacUrl(cfg) || cur.Replace('\\', '/').EndsWith("/ghsni.pac", StringComparison.OrdinalIgnoreCase);
    }

    public static void DisablePac(AppConfig cfg)
    {
        StopPacServer();
        SetPacUrl(cfg.PreviousPacUrl);
        Log.Write(cfg.PreviousPacUrl.Length == 0
            ? "系统 PAC 已关闭（AutoConfigURL 已删除）"
            : $"系统 PAC 已还原为 {cfg.PreviousPacUrl}");
    }

    private static void SetPacUrl(string url)
    {
        using (var k = Registry.CurrentUser.OpenSubKey(RegPath, writable: true))
        {
            if (k == null) throw new InvalidOperationException("打不开 Internet Settings 注册表键");
            if (url.Length == 0) k.DeleteValue(PacValue, throwOnMissingValue: false);
            else k.SetValue(PacValue, url, RegistryValueKind.String);
        }
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
    }
}
