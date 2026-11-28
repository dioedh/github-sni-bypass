using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace GhsniPc;

internal static class Program
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetDllDirectory(string path);

    [STAThread]
    private static void Main(string[] args)
    {
        // WinDivert.dll 放在 exe 同目录，显式把它加进搜索路径
        SetDllDirectory(AppContext.BaseDirectory);

        var cfg = AppConfig.Load();

        // 计划任务走无界面模式：GhsniPc.exe --refresh
        if (args.Length > 0 && args[0].Equals("--refresh", StringComparison.OrdinalIgnoreCase))
            Environment.Exit(RefreshJob.RunHeadless(cfg));

        // 命令行装/卸定时刷新，方便脚本化部署
        if (args.Length > 0 && args[0].Equals("--install-task", StringComparison.OrdinalIgnoreCase))
            Environment.Exit(TaskManager.Install(cfg.RefreshMinutes) ? 0 : 1);
        if (args.Length > 0 && args[0].Equals("--remove-task", StringComparison.OrdinalIgnoreCase))
            Environment.Exit(TaskManager.Remove() ? 0 : 1);

        // 卸载前置：把 PAC 还原、hosts 段清掉、代理停掉，供安装器的卸载程序调用
        if (args.Length > 0 && args[0].Equals("--restore", StringComparison.OrdinalIgnoreCase))
        {
            try { ProxyManager.StopPacServer(); } catch { }
            try { ProxyManager.DisablePac(cfg); } catch { }
            try { ProxyManager.Stop(); } catch { }
            try
            {
                if (HostsManager.IsApplied) HostsManager.Remove();
                HostsManager.FlushDns();
            }
            catch { }
            Console.WriteLine("restore-ok");
            Environment.Exit(0);
        }

        // 命令行一键启用 / 一键关闭（跟界面同一个按钮走同一套流程），便于脚本与自测
        if (args.Length > 0 && args[0].Equals("--enable-all", StringComparison.OrdinalIgnoreCase))
        {
            var r = new Redirector(cfg, Log.Write);
            var (fails, _) = Chain.EnableAsync(cfg, r).GetAwaiter().GetResult();
            Console.WriteLine($"enable-all fails={fails}");
            Environment.Exit(fails == 0 ? 0 : 2);
        }
        if (args.Length > 0 && args[0].Equals("--disable-all", StringComparison.OrdinalIgnoreCase))
        {
            Chain.Disable(cfg, null);
            Console.WriteLine("disable-all ok");
            Environment.Exit(0);
        }

        // 自测用：--redir-test <秒> [dry|live]，跑一会儿再停，把统计写进报告文件
        if (args.Length > 0 && args[0].Equals("--redir-test", StringComparison.OrdinalIgnoreCase))
        {
            int secs = args.Length > 1 ? int.Parse(args[1]) : 20;
            bool dry = args.Length > 2 && args[2].Equals("dry", StringComparison.OrdinalIgnoreCase);
            if (!dry) ProxyManager.Start(cfg);
            var r = new Redirector(cfg, Log.Write);
            bool ok = r.Start(dry);
            Thread.Sleep(TimeSpan.FromSeconds(secs));
            r.Stop();
            if (!dry) ProxyManager.Stop();
            string report = $"ok={ok} dry={dry} packets={r.Packets} parseFails={r.ParseFails} syns={r.Syns} flows={r.Flows} rewritten={r.Rewritten} skipped={r.Skipped} " +
                            $"upstreamErr={r.UpstreamErrors} lastError={r.LastError}";
            Paths.EnsureDirs();
            File.WriteAllText(Path.Combine(Paths.Root, "redir-report.txt"), report);
            Console.WriteLine(report);
            Environment.Exit(ok ? 0 : 1);
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}
