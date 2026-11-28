using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

namespace GhsniSetup;

internal sealed class SetupForm : Form
{
    private readonly bool _uninstallMode;
    private readonly TextBox _path = new();
    private readonly CheckBox _desktop = new();
    private readonly CheckBox _startMenu = new();
    private readonly CheckBox _runAfter = new();
    private readonly TextBox _log = new();
    private readonly Button _mainBtn = new();
    private readonly Button _closeBtn = new();

    public SetupForm(bool uninstallMode)
    {
        _uninstallMode = uninstallMode;
        Text = uninstallMode ? $"{Program.AppName} 卸载" : $"{Program.AppName} v{Program.Version} 安装";
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(620, 400);
        Font = new Font("Microsoft YaHei UI", 9f);

        var title = new Label
        {
            Text = uninstallMode ? "卸载 GitHub SNI Bypass (PC)" : "安装 GitHub SNI Bypass (PC)",
            Font = new Font("Microsoft YaHei UI", 13f, FontStyle.Bold),
            AutoSize = true, Location = new Point(18, 14),
        };
        Controls.Add(title);

        var sub = new Label
        {
            Text = uninstallMode
                ? "会先停掉程序、还原 PAC 与 hosts 段、移除定时任务，再删除文件。"
                : "hosts 钉定 + 本地 SOCKS + PAC 局部代理 + 网段重定向。装到 Program Files，附卸载程序。",
            AutoSize = false, Width = 580, Height = 36, Location = new Point(20, 46),
            ForeColor = Color.DimGray,
        };
        Controls.Add(sub);

        Label MkLabel(string t, int y)
        {
            var l = new Label { Text = t, AutoSize = true, Location = new Point(20, y) };
            return l;
        }

        Controls.Add(MkLabel("安装目录", 92));
        _path.Location = new Point(90, 88);
        _path.Width = 420;
        _path.Text = Program.DefaultDir;
        _path.ReadOnly = _uninstallMode;
        Controls.Add(_path);

        var browse = new Button { Text = "浏览…", Location = new Point(520, 87), Width = 78, Height = 25 };
        browse.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog { SelectedPath = _path.Text };
            if (dlg.ShowDialog(this) == DialogResult.OK) _path.Text = dlg.SelectedPath;
        };
        browse.Enabled = !_uninstallMode;
        Controls.Add(browse);

        _desktop.Text = "创建桌面快捷方式";
        _desktop.Location = new Point(90, 126);
        _desktop.AutoSize = true;
        _desktop.Checked = true;
        Controls.Add(_desktop);

        _startMenu.Text = "加入开始菜单";
        _startMenu.Location = new Point(250, 126);
        _startMenu.AutoSize = true;
        _startMenu.Checked = true;
        Controls.Add(_startMenu);

        _runAfter.Text = "安装完成后立即启动";
        _runAfter.Location = new Point(380, 126);
        _runAfter.AutoSize = true;
        Controls.Add(_runAfter);

        _log.Multiline = true;
        _log.ReadOnly = true;
        _log.ScrollBars = ScrollBars.Vertical;
        _log.Location = new Point(20, 160);
        _log.Size = new Size(578, 180);
        _log.BackColor = Color.White;
        Controls.Add(_log);

        _mainBtn.Text = uninstallMode ? "卸载" : "安装";
        _mainBtn.Location = new Point(410, 355);
        _mainBtn.Width = 90;
        _mainBtn.Height = 30;
        _mainBtn.Click += (_, _) => { if (_uninstallMode) DoUninstall(); else DoInstall(); };
        Controls.Add(_mainBtn);

        _closeBtn.Text = "退出";
        _closeBtn.Location = new Point(510, 355);
        _closeBtn.Width = 88;
        _closeBtn.Height = 30;
        _closeBtn.Click += (_, _) => Close();
        Controls.Add(_closeBtn);

        if (_uninstallMode)
        {
            var dir = Program.InstalledDir();
            _path.Text = dir;
            _desktop.Checked = false;
            _startMenu.Checked = false;
            Log($"检测到安装位置：{dir}");
        }
        else if (File.Exists(Path.Combine(Program.InstalledDir(), Program.MainExe)))
        {
            _path.Text = Program.InstalledDir();
            Log($"该目录已装过一版，继续安装会覆盖程序文件。");
        }
    }

    private void Log(string s)
    {
        _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {s}{Environment.NewLine}");
    }

    private void DoInstall()
    {
        var dir = _path.Text.Trim();
        if (dir.Length < 3 || !Path.IsPathRooted(dir))
        {
            MessageBox.Show(this, "请填一个完整的安装目录。", "目录不合法", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (Program.GetProcesses("GhsniPc").Length + Program.GetProcesses("ciadpi").Length > 0)
        {
            if (MessageBox.Show(this, "程序正在运行，安装前需要先关掉它。现在关掉吗？", "程序在运行",
                    MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK)
                return;
            Program.KillByName("GhsniPc");
            Program.KillByName("ciadpi");
            Log("已结束正在运行的主程序与 ciadpi。");
        }

        try
        {
            _mainBtn.Enabled = false;
            Log($"开始写入 {dir} …");
            Program.ExtractPayload(dir);
            foreach (var f in Program.Payload)
                Log($"  {f}  {new FileInfo(Path.Combine(dir, f)).Length} 字节");

            // 卸载程序：把自己复制一份过去
            var self = Environment.ProcessPath!;
            var unins = Path.Combine(dir, Program.UninstallExe);
            File.Copy(self, unins, true);
            Log($"已放置卸载程序：{unins}");

            var exe = Path.Combine(dir, Program.MainExe);
            if (_desktop.Checked)
            {
                Program.CreateShortcut(Program.DesktopLnk(), exe, dir, Program.AppName);
                Log("已创建桌面快捷方式。");
            }
            if (_startMenu.Checked)
            {
                var sm = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), Program.AppName + ".lnk");
                Program.CreateShortcut(sm, exe, dir, Program.AppName);
                Log("已加入开始菜单。");
            }

            using (var k = Registry.LocalMachine.CreateSubKey(Program.RegKey))
            {
                k.SetValue("DisplayName", Program.AppName);
                k.SetValue("DisplayVersion", Program.Version);
                k.SetValue("Publisher", Program.Publisher);
                k.SetValue("InstallLocation", dir);
                k.SetValue("DisplayIcon", exe);
                k.SetValue("UninstallString", $"\"{unins}\" /uninstall");
                k.SetValue("QuietUninstallString", $"\"{unins}\" /uninstall");
                k.SetValue("NoModify", 1, RegistryValueKind.DWord);
                k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                k.SetValue("EstimatedSize", 620, RegistryValueKind.DWord);
            }
            Log("已登记到「应用和功能」列表。");
            Log("安装完成。首次点开主程序会弹 UAC（它要改 hosts、装驱动、改系统代理）。");

            _mainBtn.Text = "重新安装";
            _mainBtn.Enabled = true;

            if (_runAfter.Checked)
            {
                Program.StartMain(dir);
                Log("已启动主程序。");
            }
        }
        catch (Exception ex)
        {
            _mainBtn.Enabled = true;
            Log("安装失败：" + ex.Message);
            MessageBox.Show(this, "安装失败：" + ex.Message, "出错", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void DoUninstall()
    {
        var dir = _path.Text.Trim();
        if (MessageBox.Show(this, $"将从 {dir} 移除程序，\n并还原 PAC 设置、清掉 hosts 里的 GitHub 段、移除定时刷新任务。\n继续吗？",
                "确认卸载", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return;

        try
        {
            _mainBtn.Enabled = false;
            Log("先让主程序收尾（还原 PAC / 清 hosts 段 / 移除定时任务）…");
            var rc1 = Program.RunMain(dir, "--remove-task");
            Log($"  移除定时任务：{(rc1 == 0 ? "完成" : "跳过或失败")}");
            var rc2 = Program.RunMain(dir, "--restore");
            Log($"  还原 PAC 与 hosts：{(rc2 == 0 ? "完成" : "跳过或失败")}");

            Program.KillByName("GhsniPc");
            Program.KillByName("ciadpi");
            Log("已结束残留进程。");

            foreach (var lnk in new[]
                     {
                         Program.DesktopLnk(),
                         Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), Program.AppName + ".lnk"),
                     })
            {
                try { if (File.Exists(lnk)) { File.Delete(lnk); Log($"已删除快捷方式 {Path.GetFileName(lnk)}"); } } catch { }
            }

            using (var k = Registry.LocalMachine.OpenSubKey(Program.RegKey, true))
            {
                if (k != null)
                {
                    Registry.LocalMachine.DeleteSubKeyTree(Program.RegKey, false);
                    Log("已从「应用和功能」移除登记。");
                }
            }

            foreach (var f in Program.Payload)
            {
                try { File.Delete(Path.Combine(dir, f)); } catch { }
            }
            Log("程序文件已删除。");
            Log("剩下的目录和卸载程序会在退出后自动清理。");

            var self = Environment.ProcessPath!;
            Program.ScheduleSelfDelete(dir, self);
            Close();
        }
        catch (Exception ex)
        {
            _mainBtn.Enabled = true;
            Log("卸载失败：" + ex.Message);
        }
    }
}
