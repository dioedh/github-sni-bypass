using System.Text;

namespace GhsniPc;

public static class Paths
{
    // 测试时可覆盖根目录与 hosts 路径，避免动真机 hosts
    private static string RootOverride => Environment.GetEnvironmentVariable("GHSNI_ROOT") ?? "";

    public static readonly string Root = RootOverride.Length > 0
        ? RootOverride
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ghsni-pc");

    public static readonly string LogFile = Path.Combine(Root, "ghsni.log");
    public static readonly string BackupDir = Path.Combine(Root, "backups");
    public static readonly string ConfigFile = Path.Combine(Root, "config.json");

    public static readonly string HostsFile = Environment.GetEnvironmentVariable("GHSNI_HOSTS_OVERRIDE") is { Length: > 0 } o
        ? o
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");

    public static void EnsureDirs()
    {
        Directory.CreateDirectory(Root);
        Directory.CreateDirectory(BackupDir);
    }
}

public static class Log
{
    private static readonly object Gate = new();
    private const long MaxBytes = 512 * 1024;

    public static event Action<string>? Line;

    public static void Write(string message)
    {
        string line = $"[{DateTime.Now:HH:mm:ss}] {message}";
        try
        {
            lock (Gate)
            {
                Paths.EnsureDirs();
                if (File.Exists(Paths.LogFile) && new FileInfo(Paths.LogFile).Length > MaxBytes)
                {
                    string old = Paths.LogFile + ".1";
                    if (File.Exists(old)) File.Delete(old);
                    File.Move(Paths.LogFile, old);
                }
                File.AppendAllText(Paths.LogFile, line + "\r\n", new UTF8Encoding(false));
            }
        }
        catch { /* 日志失败不能影响主流程 */ }
        Line?.Invoke(line);
    }
}
