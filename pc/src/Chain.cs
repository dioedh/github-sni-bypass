namespace GhsniPc;

/// <summary>按钮背后的那条链路，界面和命令行共用一套：钉定 → 代理 → PAC → 重定向。</summary>
internal static class Chain
{
    public static async Task<(int Fails, RefreshJob.Outcome? Outcome)> EnableAsync(AppConfig cfg, Redirector? redir)
    {
        int fails = 0;
        RefreshJob.Outcome? outcome = null;

        Log.Write("① 钉定：刷表 + 测候选 + 写 hosts…");
        try
        {
            outcome = await RefreshJob.RunAsync(cfg, Log.Write);
            if (!outcome.Ok) { fails++; Log.Write($"钉定没写成：{outcome.Error}"); }
        }
        catch (Exception ex) { fails++; Log.Write("钉定失败：" + ex.Message); }

        Log.Write("② 本地代理…");
        try
        {
            if (!ProxyManager.Start(cfg)) { fails++; Log.Write("代理没起来"); }
        }
        catch (Exception ex) { fails++; Log.Write("代理失败：" + ex.Message); }

        Log.Write("③ PAC…");
        try
        {
            if (!ProxyManager.IsRunning) { fails++; Log.Write("代理没起来，PAC 跳过"); }
            else if (!ProxyManager.EnablePac(cfg)) { fails++; Log.Write("PAC 没启用"); }
        }
        catch (Exception ex) { fails++; Log.Write("PAC 失败：" + ex.Message); }

        Log.Write("④ 网段重定向…");
        try
        {
            if (redir == null) { fails++; Log.Write("重定向组件没初始化"); }
            else if (!redir.Start()) { fails++; Log.Write("重定向没起来：驱动没加载或被拦"); }
        }
        catch (Exception ex) { fails++; Log.Write("重定向失败：" + ex.Message); }

        Log.Write(fails == 0 ? "全部启用完成。" : $"部分启用：{fails} 步没成功，看上面日志。");
        return (fails, outcome);
    }

    public static void Disable(AppConfig cfg, Redirector? redir)
    {
        Log.Write("① 停重定向…");
        try { redir?.Stop(); } catch (Exception ex) { Log.Write("停重定向出错：" + ex.Message); }
        Log.Write("② 停 PAC…");
        try { ProxyManager.DisablePac(cfg); } catch (Exception ex) { Log.Write("停 PAC 出错：" + ex.Message); }
        Log.Write("③ 停代理…");
        try { ProxyManager.Stop(); } catch (Exception ex) { Log.Write("停代理出错：" + ex.Message); }
        Log.Write("④ 还原 hosts…");
        try
        {
            if (HostsManager.IsApplied) HostsManager.Remove();
            HostsManager.FlushDns();
        }
        catch (Exception ex) { Log.Write("还原 hosts 出错：" + ex.Message); }
        Log.Write("已全部关闭，系统回到原样。");
    }
}
