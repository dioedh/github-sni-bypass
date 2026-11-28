using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;

namespace GhsniPc;

/// <summary>单按钮界面：一个按钮把「钉定 + 代理 + PAC + 网段重定向」一次拉起，再点一次全部收掉。</summary>
public sealed class MainForm : Form
{
    private readonly AppConfig _cfg = AppConfig.Load();

    private readonly Label _lblState = new();
    private readonly Label _lblChain = new();
    private readonly Label _lblDetail = new();
    private readonly DataGridView _grid = new();
    private readonly RichTextBox _log = new();

    private readonly Button _btnMain = new();
    private readonly CheckBox _chkAdv = new();
    private readonly FlowLayoutPanel _advBar = new();
    private readonly Button _btnCheck = new();
    private readonly Button _btnVerify = new();
    private readonly Button _btnTask = new();
    private readonly Button _btnRollback = new();
    private readonly Button _btnDry = new();
    private readonly Button _btnOpenLog = new();
    private Redirector? _redirector;

    private readonly System.Windows.Forms.Timer _timer = new();
    private string _lastProbe = "未探测";
    private bool _busy;
    private DateTime _taskCachedAt = DateTime.MinValue;
    private bool _taskCached;

    private bool TaskInstalled()
    {
        if ((DateTime.Now - _taskCachedAt).TotalSeconds > 30)
        {
            _taskCached = TaskManager.Exists();
            _taskCachedAt = DateTime.Now;
        }
        return _taskCached;
    }

    public MainForm()
    {
        Text = "GitHub SNI Bypass (PC) v3.0";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(760, 540);
        Size = new Size(860, 660);
        Font = new Font("Microsoft YaHei UI", 9F);

        var top = new Panel { Dock = DockStyle.Top, Height = 190, Padding = new Padding(16, 12, 16, 8) };

        _lblState.AutoSize = true;
        _lblState.Font = new Font("Microsoft YaHei UI", 15F, FontStyle.Bold);
        _lblState.Location = new Point(16, 10);
        _lblState.Text = "未启用";

        _lblChain.AutoSize = true;
        _lblChain.ForeColor = Color.DimGray;
        _lblChain.Location = new Point(18, 46);
        _lblChain.Text = "钉定 — · 代理 — · PAC — · 重定向 —";

        _btnMain.Location = new Point(18, 72);
        _btnMain.Size = new Size(230, 56);
        _btnMain.Font = new Font("Microsoft YaHei UI", 12F, FontStyle.Bold);
        _btnMain.FlatStyle = FlatStyle.Flat;
        _btnMain.FlatAppearance.BorderSize = 1;

        _advBar.Location = new Point(258, 78);
        _advBar.Size = new Size(560, 34);
        _advBar.WrapContents = false;
        _chkAdv.Text = "高级";
        _chkAdv.AutoSize = true;
        _chkAdv.Location = new Point(258, 118);
        _chkAdv.CheckedChanged += (_, _) => { _advBar.Visible = _chkAdv.Checked; };

        StyleButton(_btnCheck, "自检（直连）", 110);
        StyleButton(_btnVerify, "验证代理", 100);
        StyleButton(_btnTask, "定时刷新", 100);
        StyleButton(_btnRollback, "回滚 hosts", 105);
        StyleButton(_btnDry, "干跑统计", 100);
        StyleButton(_btnOpenLog, "日志目录", 100);
        _advBar.Controls.AddRange(new Control[] { _btnCheck, _btnVerify, _btnTask, _btnRollback, _btnDry, _btnOpenLog });
        _advBar.Visible = false;

        _lblDetail.AutoSize = true;
        _lblDetail.ForeColor = Color.Gray;
        _lblDetail.Location = new Point(18, 150);

        top.Controls.AddRange(new Control[] { _lblState, _lblChain, _btnMain, _advBar, _chkAdv, _lblDetail });

        _grid.Dock = DockStyle.Top;
        _grid.Height = 200;
        _grid.ReadOnly = true;
        _grid.AllowUserToAddRows = false;
        _grid.AllowUserToResizeRows = false;
        _grid.RowHeadersVisible = false;
        _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _grid.BorderStyle = BorderStyle.FixedSingle;
        _grid.Columns.Add("name", "域名 / 项目");
        _grid.Columns.Add("status", "状态");
        _grid.Columns.Add("ms", "耗时(ms)");
        _grid.Columns.Add("kbps", "速率(KB/s)");
        _grid.Columns.Add("note", "说明");
        foreach (var c in new[] { "status", "ms", "kbps" })
        {
            _grid.Columns[c].AutoSizeMode = DataGridViewAutoSizeColumnMode.None;
            _grid.Columns[c].Width = c == "kbps" ? 100 : 90;
        }

        _log.Dock = DockStyle.Fill;
        _log.ReadOnly = true;
        _log.BackColor = Color.FromArgb(250, 250, 250);
        _log.Font = new Font("Consolas", 9F);
        _log.BorderStyle = BorderStyle.None;

        Controls.Add(_log);
        Controls.Add(_grid);
        Controls.Add(top);

        _btnMain.Click += async (_, _) => await RunAsync(async () => { if (IsEnabledNow()) await DisableAllAsync(); else await EnableAllAsync(); });
        _btnCheck.Click += async (_, _) => await RunAsync(CheckAsync);
        _btnVerify.Click += async (_, _) => await RunAsync(VerifyProxyAsync);
        _btnTask.Click += async (_, _) => await RunAsync(async () =>
        {
            if (TaskInstalled()) TaskManager.Remove(); else TaskManager.Install(_cfg.RefreshMinutes);
            _taskCachedAt = DateTime.MinValue;
            await Task.CompletedTask;
        });
        _btnRollback.Click += async (_, _) => await RunAsync(async () =>
        {
            var file = HostsManager.RestoreNewestBackup();
            if (file == null) Log.Write("没有可用的备份");
            else { HostsManager.FlushDns(); Log.Write($"已回滚到 {Path.GetFileName(file)}"); }
            await Task.CompletedTask;
        });
        _btnDry.Click += async (_, _) => await RunAsync(async () =>
        {
            if (_redirector?.Running == true) { Log.Write("重定向正在跑，先关掉再干跑"); return; }
            _redirector ??= new Redirector(_cfg, Log.Write);
            _redirector.Start(dryRun: true);
            AppendLog("干跑：只统计会命中的连接，不改包。看完再点一次主按钮外的“干跑统计”不会生效，点“全部关闭”即可停。");
            await Task.CompletedTask;
        });
        _btnOpenLog.Click += (_, _) =>
        {
            Paths.EnsureDirs();
            Process.Start(new ProcessStartInfo("explorer.exe", Paths.Root) { UseShellExecute = true });
        };

        Log.Line += AppendLog;
        Load += (_, _) =>
        {
            AppendLog($"工作目录：{Paths.Root}");
            AppendLog($"代理端口 {_cfg.ProxyPort} · PAC 端口 {_cfg.PacPort} · 参数「{_cfg.ProxyArgs}」");
            AppendLog("点一下按钮就是全套：刷表钉定 → 起本地代理 → 启用 PAC → 开启网段重定向。");
            RefreshState();
        };
        FormClosing += OnClosing;
        FormClosed += (_, _) => Log.Line -= AppendLog;

        _timer.Interval = 3000;
        _timer.Tick += (_, _) => RefreshState();
        _timer.Start();
    }

    private static void StyleButton(Button b, string text, int width)
    {
        b.Text = text;
        b.Width = width;
        b.Height = 30;
        b.FlatStyle = FlatStyle.Flat;
        b.FlatAppearance.BorderColor = Color.FromArgb(200, 200, 200);
        b.Margin = new Padding(0, 0, 8, 0);
    }

    private bool IsEnabledNow() =>
        HostsManager.IsApplied || ProxyManager.IsRunning || ProxyManager.IsPacEnabled(_cfg) || (_redirector?.Running ?? false);

    private void AppendLog(string line)
    {
        if (IsDisposed) return;
        _log.AppendText(line + Environment.NewLine);
        _log.SelectionStart = _log.TextLength;
        _log.ScrollToCaret();
    }

    private void OnClosing(object? sender, FormClosingEventArgs e)
    {
        _timer.Stop();
        try
        {
            _redirector?.Stop();
            _redirector = null;
            if (ProxyManager.IsPacEnabled(_cfg)) ProxyManager.DisablePac(_cfg);
            ProxyManager.Stop();
        }
        catch { }
    }

    private void RefreshState()
    {
        bool applied = HostsManager.IsApplied;
        int count = applied ? HostsManager.EntryCount : 0;
        bool proxy = ProxyManager.IsRunning;
        bool pac = ProxyManager.IsPacEnabled(_cfg);
        bool redir = _redirector?.Running ?? false;
        bool task = TaskInstalled();
        bool any = applied || proxy || pac || redir;

        _lblState.Text = any ? "已启用" : "未启用";
        _lblState.ForeColor = any ? Color.FromArgb(0, 120, 60) : Color.FromArgb(150, 60, 60);
        _lblChain.Text = $"钉定 {(applied ? count + " 条" : "—")} · 代理 {(proxy ? "在跑" : "—")} · PAC {(pac ? "已启用" : "—")} · 重定向 {(redir ? "开" : "—")}";

        string redirInfo = redir ? $"重定向 流 {_redirector!.Flows} / 改包 {_redirector.Rewritten} / 跳过 {_redirector.Skipped}" : "重定向未开";
        _lblDetail.Text = $"hosts 备份 {HostsManager.BackupCount} 份 · 定时刷新 {(task ? "已装" : "未装")} · {redirInfo} · 最近探测：{_lastProbe}";

        _btnMain.Text = any ? "全部关闭并还原" : "一键启用";
        _btnMain.BackColor = any ? Color.FromArgb(255, 238, 238) : Color.FromArgb(232, 248, 236);
        _btnMain.Enabled = !_busy;
        _btnCheck.Enabled = !_busy;
        _btnVerify.Enabled = !_busy && proxy;
        _btnRollback.Enabled = !_busy && HostsManager.BackupCount > 0;
        _btnDry.Enabled = !_busy && !redir;
        _btnTask.Text = task ? "卸定时刷新" : "装定时刷新";
    }

    private async Task RunAsync(Func<Task> body)
    {
        if (_busy) return;
        _busy = true;
        RefreshState();
        UseWaitCursor = true;
        try { await body(); }
        catch (Exception ex) { Log.Write($"操作失败：{ex.Message}"); }
        finally
        {
            _busy = false;
            UseWaitCursor = false;
            RefreshState();
        }
    }

    /// <summary>一条链路全开：钉定 → 代理 → PAC → 重定向，细节都在 Chain 里。</summary>
    private async Task EnableAllAsync()
    {
        _redirector ??= new Redirector(_cfg, Log.Write);
        var (fails, outcome) = await Chain.EnableAsync(_cfg, _redirector);
        if (outcome != null)
            AddRows(outcome.Pings.Select(p => new object[] { $"候选 {p.Ip}", p.Ok ? "通" : "不可用", p.Ms, "-", p.Note }));
        await ProbeAllAsync();
        await VerifyProxyAsync();
        if (fails > 0) Log.Write("有步骤没成功：浏览器可用 PAC，git/npm 靠重定向，具体看上面日志。");
    }

    /// <summary>一键收掉：停重定向 → 停 PAC → 停代理 → 还原 hosts。</summary>
    private async Task DisableAllAsync()
    {
        Chain.Disable(_cfg, _redirector);
        _redirector = null;
        await Task.CompletedTask;
    }
    private async Task CheckAsync()
    {
        Log.Write("自检（直连，不经代理）…");
        if (!HostsManager.IsApplied) Log.Write("提示：hosts 未应用本程序钉定，结果反映系统原始解析");
        var results = await Task.WhenAll(_cfg.ProbeUrls.Select((u, i) =>
            Prober.ProbeAsync(u, _cfg.TimeoutSec, measure: i == 0)));
        ShowResults(results, "直连");
    }

    private async Task VerifyProxyAsync()
    {
        if (!ProxyManager.IsRunning) { Log.Write("代理没在跑，跳过链路验证"); return; }
        Log.Write("验证链路（经本地 SOCKS）…");
        var socks = $"socks5://127.0.0.1:{_cfg.ProxyPort}";
        var results = await Task.WhenAll(_cfg.ProxyProbeUrls.Select((u, i) =>
            Prober.ProbeAsync(u, _cfg.TimeoutSec, measure: i == 1, socksProxy: socks)));
        ShowResults(results, "经代理");
    }

    private async Task ProbeAllAsync()
    {
        var results = await Task.WhenAll(_cfg.ProbeUrls.Select((u, i) =>
            Prober.ProbeAsync(u, _cfg.TimeoutSec, measure: i == 0)));
        ShowResults(results, "直连");
        await Task.CompletedTask;
    }

    private void ShowResults(ProbeResult[] results, string tag)
    {
        AddRows(results.Select(r => new object[]
        {
            $"{r.Name}（{tag}）", r.Ok ? $"OK {r.Status}" : $"失败 {r.Status}", r.Ms,
            r.Kbps > 0 ? r.Kbps.ToString("0.0") : "-", r.Note
        }));
        var ok = results.Count(r => r.Ok);
        _lastProbe = $"{tag} {ok}/{results.Length} 通（{DateTime.Now:HH:mm:ss}）";
        Log.Write($"{tag}：{string.Join("，", results.Select(r => $"{r.Name} {(r.Ok ? r.Status : "失败")}/{r.Ms}ms"))}");
    }

    private void AddRows(IEnumerable<object[]> rows)
    {
        foreach (var row in rows)
        {
            int i = _grid.Rows.Add(row);
            var ok = row[1]?.ToString() is string s && (s == "通" || s.StartsWith("OK"));
            _grid.Rows[i].DefaultCellStyle.ForeColor = ok ? Color.FromArgb(0, 110, 55) : Color.FromArgb(160, 50, 50);
        }
    }
}
