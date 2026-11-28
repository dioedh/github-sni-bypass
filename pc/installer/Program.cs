using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace GhsniSetup;

internal static class Program
{
    public const string AppName = "GitHub SNI Bypass (PC)";
    public const string Version = "3.0";
    public const string Publisher = "Delete&";
    public const string RegKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\GhsniPc";
    public const string DefaultDir = @"C:\Program Files\GitHub SNI Bypass PC";
    public const string MainExe = "GhsniPc.exe";
    public const string UninstallExe = "Uninstall.exe";

    /// <summary>随安装包一起带上的文件清单（内嵌资源名 → 目标文件名）。</summary>
    public static readonly string[] Payload =
    {
        "GhsniPc.exe", "ciadpi.exe", "WinDivert.dll", "WinDivert64.sys", "README.md",
    };

    [STAThread]
    private static void Main(string[] args)
    {
        var exeName = Path.GetFileName(Environment.ProcessPath ?? "");

        // 自测：把内嵌的载荷解到临时目录，核对大小，不碰系统
        if (args.Length > 0 && args[0].Equals("--verify", StringComparison.OrdinalIgnoreCase))
        {
            var dir = Path.Combine(Path.GetTempPath(), "ghsni-setup-verify");
            try { Directory.Delete(dir, true); } catch { }
            Directory.CreateDirectory(dir);
            ExtractPayload(dir);
            foreach (var f in Payload)
            {
                var fi = new FileInfo(Path.Combine(dir, f));
                Console.WriteLine($"{f}  {fi.Length}");
            }
            Console.WriteLine($"verify-ok dir={dir}");
            Environment.Exit(0);
        }

        // 命令行安装（自测/脚本用）：--install <目录> [--no-shortcuts]
        if (args.Length >= 2 && args[0].Equals("--install", StringComparison.OrdinalIgnoreCase))
        {
            var dir = args[1];
            bool shortcuts = !args.Any(a => a.Equals("--no-shortcuts", StringComparison.OrdinalIgnoreCase));
            InstallSilent(dir, shortcuts);
            Environment.Exit(0);
        }

        ApplicationConfiguration.Initialize();
        bool uninstall = exeName.StartsWith("Uninstall", StringComparison.OrdinalIgnoreCase)
            || (args.Length > 0 && args[0].Equals("--uninstall", StringComparison.OrdinalIgnoreCase));

        Application.Run(new SetupForm(uninstall));
    }

    public static string InstalledDir()
    {
        try
        {
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(RegKey);
            var loc = k?.GetValue("InstallLocation") as string;
            if (!string.IsNullOrEmpty(loc)) return loc!;
        }
        catch { }
        return DefaultDir;
    }

    public static string StreamName(string file) => "payload." + file;

    public static void ExtractPayload(string dir)
    {
        Directory.CreateDirectory(dir);
        var asm = Assembly.GetExecutingAssembly();
        foreach (var f in Payload)
        {
            using var s = asm.GetManifestResourceStream(StreamName(f))
                          ?? throw new InvalidOperationException($"安装包缺少内嵌文件 {f}");
            var target = Path.Combine(dir, f);
            using var fs = new FileStream(target, FileMode.Create, FileAccess.Write);
            s.CopyTo(fs);
        }
    }

    /// <summary>调用主程序的无界面模式（--restore / --remove-task），等它跑完。</summary>
    public static int RunMain(string dir, string arg, int timeoutMs = 20000)
    {
        var exe = Path.Combine(dir, MainExe);
        if (!File.Exists(exe)) return -1;
        try
        {
            var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = dir };
            psi.ArgumentList.Add(arg);
            using var p = Process.Start(psi);
            if (p == null) return -1;
            p.WaitForExit(timeoutMs);
            return p.ExitCode;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"run {arg} failed: {ex.Message}");
            return -1;
        }
    }

    public static Process[] GetProcesses(string name) => Process.GetProcessesByName(name);

    public static void StartMain(string dir)
    {
        try
        {
            Process.Start(new ProcessStartInfo(Path.Combine(dir, MainExe)) { WorkingDirectory = dir, UseShellExecute = true });
        }
        catch { }
    }

    public static void KillByName(string name)
    {
        foreach (var p in Process.GetProcessesByName(name))
        {
            try { p.Kill(true); p.WaitForExit(3000); } catch { }
        }
    }

    /// <summary>用 WScript.Shell 建 .lnk。</summary>
    public static void CreateShortcut(string lnkPath, string target, string workDir, string desc)
    {
        var shellType = Type.GetTypeFromProgID("WScript.Shell");
        if (shellType == null) return;
        dynamic shell = Activator.CreateInstance(shellType)!;
        dynamic lnk = shell.CreateShortcut(lnkPath);
        lnk.TargetPath = target;
        lnk.WorkingDirectory = workDir;
        lnk.Description = desc;
        lnk.Save();
        Marshal.ReleaseComObject(lnk);
        Marshal.ReleaseComObject(shell);
    }

    public static void InstallSilent(string dir, bool shortcuts)
    {
        ExtractPayload(dir);
        foreach (var f in Payload) Console.WriteLine($"install {f} {new FileInfo(Path.Combine(dir, f)).Length}");
        var self = Environment.ProcessPath!;
        File.Copy(self, Path.Combine(dir, UninstallExe), true);
        var exe = Path.Combine(dir, MainExe);
        if (shortcuts)
        {
            CreateShortcut(DesktopLnk(), exe, dir, AppName);
            CreateShortcut(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), AppName + ".lnk"), exe, dir, AppName);
            Console.WriteLine("install shortcuts ok");
        }
        using (var k = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(RegKey))
        {
            k.SetValue("DisplayName", AppName);
            k.SetValue("DisplayVersion", Version);
            k.SetValue("Publisher", Publisher);
            k.SetValue("InstallLocation", dir);
            k.SetValue("DisplayIcon", exe);
            k.SetValue("UninstallString", $"\"{Path.Combine(dir, UninstallExe)}\" /uninstall");
            k.SetValue("QuietUninstallString", $"\"{Path.Combine(dir, UninstallExe)}\" /uninstall");
            k.SetValue("NoModify", 1, Microsoft.Win32.RegistryValueKind.DWord);
            k.SetValue("NoRepair", 1, Microsoft.Win32.RegistryValueKind.DWord);
            k.SetValue("EstimatedSize", 620, Microsoft.Win32.RegistryValueKind.DWord);
        }
        Console.WriteLine("install reg ok");
        Console.WriteLine($"install-ok dir={dir}");
    }

    /// <summary>装到所有用户可见的桌面：C:\Users\Public\Desktop。</summary>
    public static string DesktopLnk() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), AppName + ".lnk");

    public static void ScheduleSelfDelete(string dir, string self)
    {
        // 自己正在运行，先让 cmd 等一会儿再把目录删掉
        var psi = new ProcessStartInfo("cmd.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            Arguments = $"/c ping -n 4 127.0.0.1 >nul & del /f /q \"{self}\" & rmdir /s /q \"{dir}\"",
        };
        Process.Start(psi);
    }
}
