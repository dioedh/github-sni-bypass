using System.Diagnostics;

namespace GhsniPc;

/// <summary>刷表 + 测候选 + 写 hosts 的完整流程，界面和定时任务共用同一套。</summary>
public static class RefreshJob
{
    public sealed class Outcome
    {
        public int Entries;
        public string BestIp = "";
        public long BestMs;
        public int TableCount;
        public List<PingResult> Pings = new();
        public string Error = "";
        public bool Ok => Error.Length == 0 && Entries > 0;
        public string Summary =>
            $"写入 {Entries} 条" +
            (BestIp.Length > 0 ? $"，钉定 {BestIp}（{BestMs}ms）" : "，无可用候选") +
            (TableCount > 0 ? $"，表 {TableCount} 条" : "，表未取到");
    }

    public static async Task<Outcome> RunAsync(AppConfig cfg, Action<string> log)
    {
        var o = new Outcome();
        try
        {
            var tableEntries = new List<string>();

            if (cfg.EnableTable)
            {
                try
                {
                    var table = await Prober.FetchTableAsync(cfg.TableUrl, cfg.TimeoutSec);
                    tableEntries.AddRange(table);
                    o.TableCount = table.Count;
                    log($"GitHub520 表取到 {table.Count} 条");
                }
                catch (Exception ex)
                {
                    log($"拉表失败（继续用候选 IP 钉定）：{ex.Message}");
                }
            }

            var timeout = Math.Min(cfg.TimeoutSec, 8);
            o.Pings = (await Task.WhenAll(cfg.Candidates.Select(
                ip => Prober.TestCandidateAsync(ip, "raw.githubusercontent.com", timeout)))).ToList();

            foreach (var p in o.Pings)
                log($"候选 {p.Ip}  {(p.Ok ? "通" : "不可用")}  {p.Ms}ms");

            var best = o.Pings.Where(p => p.Ok).OrderBy(p => p.Ms).FirstOrDefault();

            // 钉定写在表条目之前：Windows 取第一条匹配，表里的同名条目会把钉定盖掉。
            var entries = new List<string>();
            var pinned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (best == null)
            {
                log("所有候选都不通，只写表里的主域 IP");
            }
            else
            {
                o.BestIp = best.Ip;
                o.BestMs = best.Ms;
                log($"选中 {best.Ip}（握手 {best.Ms}ms）");
                foreach (var d in cfg.PinDomains)
                {
                    entries.Add($"{best.Ip} {d}");
                    pinned.Add(d);
                }
            }

            foreach (var e in tableEntries)
            {
                var parts = e.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 2 && pinned.Contains(parts[1])) continue;
                entries.Add(e);
            }

            if (entries.Count == 0)
            {
                o.Error = "没有任何可写入的条目";
                log(o.Error);
                return o;
            }

            o.Entries = HostsManager.Apply(entries);
            HostsManager.FlushDns();
            log($"钉定完成：{o.Summary}");
            return o;
        }
        catch (Exception ex)
        {
            o.Error = ex.Message;
            log($"刷新失败：{ex.Message}");
            return o;
        }
    }

    /// <summary>无界面模式：GhsniPc.exe --refresh，供计划任务调用。</summary>
    public static int RunHeadless(AppConfig cfg)
    {
        Action<string> toLog = msg => Log.Write(msg);
        try
        {
            var o = RunAsync(cfg, toLog).GetAwaiter().GetResult();
            Console.WriteLine(o.Summary);
            return o.Ok ? 0 : 1;
        }
        catch (Exception ex)
        {
            Log.Write($"刷新异常：{ex.Message}");
            Console.WriteLine($"刷新异常：{ex.Message}");
            return 2;
        }
    }
}

/// <summary>每小时刷新用的计划任务（本工具自己装、自己卸）。</summary>
public static class TaskManager
{
    public const string TaskName = "GhsniPcRefresh";

    private static int Run(params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo("schtasks.exe")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var p = Process.Start(psi);
            if (p == null) return -1;
            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            Log.Write($"schtasks {string.Join(' ', args)} → {p.ExitCode} {output.Trim()}");
            return p.ExitCode;
        }
        catch (Exception ex)
        {
            Log.Write($"schtasks 调用失败：{ex.Message}");
            return -1;
        }
    }

    public static bool Exists() => Run("/query", "/tn", TaskName) == 0;

    public static bool Install(int minutes)
    {
        string exe = Environment.ProcessPath ?? "";
        if (exe.Length == 0 || exe.EndsWith("dotnet.exe", StringComparison.OrdinalIgnoreCase))
        {
            Log.Write("当前不是独立 exe 运行，装不了计划任务（请用发布版 GhsniPc.exe）");
            return false;
        }
        string tr = $"\"{exe}\" --refresh";
        int rc = Run("/create", "/tn", TaskName, "/tr", tr,
                     "/sc", "minute", "/mo", minutes.ToString(), "/rl", "highest", "/f");
        Log.Write(rc == 0 ? $"定时刷新已安装（每 {minutes} 分钟）：{tr}" : $"安装定时刷新失败（schtasks 返回 {rc}）");
        return rc == 0;
    }

    public static bool Remove()
    {
        int rc = Run("/delete", "/tn", TaskName, "/f");
        Log.Write(rc == 0 ? "定时刷新任务已删除" : $"删除定时刷新失败（schtasks 返回 {rc}，可能本来就没有）");
        return rc == 0;
    }
}
