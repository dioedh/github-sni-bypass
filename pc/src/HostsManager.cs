using System.Text;
using System.Text.RegularExpressions;

namespace GhsniPc;

public static class HostsManager
{
    public const string BeginMark = "# >>> GitHub SNI Bypass PC BEGIN >>>";
    public const string EndMark = "# <<< GitHub SNI Bypass PC END <<<";

    public static bool IsApplied => ReadLines().Any(l => l.Trim() == BeginMark);

    public static int EntryCount
    {
        get
        {
            bool inside = false;
            int n = 0;
            foreach (var raw in ReadLines())
            {
                var l = raw.Trim();
                if (l == BeginMark) { inside = true; continue; }
                if (l == EndMark) { inside = false; continue; }
                if (inside && l.Length > 0 && !l.StartsWith("#")) n++;
            }
            return n;
        }
    }

    public static int BackupCount =>
        Directory.Exists(Paths.BackupDir)
            ? Directory.GetFiles(Paths.BackupDir, "hosts.bak.*").Length
            : 0;

    public static string[] ReadLines()
    {
        try
        {
            if (!File.Exists(Paths.HostsFile)) return Array.Empty<string>();
            var text = File.ReadAllText(Paths.HostsFile, Encoding.UTF8);
            return text.Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd('\r')).ToArray();
        }
        catch (Exception ex)
        {
            Log.Write($"读 hosts 失败：{ex.Message}");
            return Array.Empty<string>();
        }
    }

    private static void WriteLines(IEnumerable<string> lines)
    {
        Paths.EnsureDirs();
        string content = string.Join("\r\n", lines).TrimEnd() + "\r\n";
        var attrs = File.GetAttributes(Paths.HostsFile);
        if ((attrs & FileAttributes.ReadOnly) != 0)
            File.SetAttributes(Paths.HostsFile, attrs & ~FileAttributes.ReadOnly);
        File.WriteAllText(Paths.HostsFile, content, new UTF8Encoding(false));
        File.SetAttributes(Paths.HostsFile, attrs);
    }

    /// <summary>备份当前（不含本模块段）的 hosts，保留最近 5 份，另外永久留一份 hosts.orig.txt。</summary>
    private static void Backup()
    {
        Paths.EnsureDirs();
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        string dst = Path.Combine(Paths.BackupDir, $"hosts.bak.{stamp}.txt");
        File.Copy(Paths.HostsFile, dst, true);

        string orig = Path.Combine(Paths.BackupDir, "hosts.orig.txt");
        if (!File.Exists(orig)) File.Copy(Paths.HostsFile, orig, true);

        var old = Directory.GetFiles(Paths.BackupDir, "hosts.bak.*").OrderByDescending(f => f).Skip(5);
        foreach (var f in old)
        {
            try { File.Delete(f); } catch { }
        }
    }

    /// <summary>去掉本模块段，返回剩余行。</summary>
    public static string[] StripBlock(string[] lines)
    {
        bool inside = false;
        var keep = new List<string>();
        foreach (var raw in lines)
        {
            var l = raw.Trim();
            if (l == BeginMark) { inside = true; continue; }
            if (l == EndMark) { inside = false; continue; }
            if (!inside) keep.Add(raw);
        }
        // 去掉尾部多余空行
        while (keep.Count > 0 && keep[^1].Trim().Length == 0) keep.RemoveAt(keep.Count - 1);
        return keep.ToArray();
    }

    public static int Apply(IEnumerable<string> entries)
    {
        var valid = new List<string>();
        foreach (var e in entries)
        {
            var s = e.Trim();
            if (s.Length == 0) continue;
            if (!Regex.IsMatch(s, @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+[A-Za-z0-9._\-]+$"))
            {
                Log.Write($"跳过非法条目：{s}");
                continue;
            }
            valid.Add(s);
        }
        if (valid.Count == 0) throw new InvalidOperationException("没有可写入的条目");

        var lines = ReadLines();
        bool alreadyMine = lines.Any(l => l.Trim() == BeginMark);
        if (!alreadyMine) Backup();

        // 注意：Windows 取 hosts 里第一条匹配，所以本模块段必须放在文件最前面，
        // 否则会被 GitHub520 同步脚本写的同名条目盖掉。
        if (lines.Any(l => l.Contains("GitHub520") || l.Contains("GH520Sync")))
            Log.Write("检测到 hosts 里已有 GitHub520 同步段，本模块段会放在最前面以优先生效");

        var keep = StripBlock(lines);
        var all = new List<string> { BeginMark };
        all.AddRange(valid);
        all.Add(EndMark);
        all.Add("");
        all.AddRange(keep);
        WriteLines(all);
        Log.Write($"hosts 已写入 {valid.Count} 条（备份保留 {BackupCount} 份）");
        return valid.Count;
    }

    public static void Remove()
    {
        var lines = ReadLines();
        if (!lines.Any(l => l.Trim() == BeginMark)) return;
        WriteLines(StripBlock(lines));
        Log.Write("hosts 里本模块的段已删除");
    }

    /// <summary>恢复最近一份备份。</summary>
    public static string? RestoreNewestBackup()
    {
        var files = Directory.Exists(Paths.BackupDir)
            ? Directory.GetFiles(Paths.BackupDir, "hosts.bak.*").OrderByDescending(f => f).ToArray()
            : Array.Empty<string>();
        if (files.Length == 0) return null;

        var attrs = File.GetAttributes(Paths.HostsFile);
        if ((attrs & FileAttributes.ReadOnly) != 0)
            File.SetAttributes(Paths.HostsFile, attrs & ~FileAttributes.ReadOnly);
        File.Copy(files[0], Paths.HostsFile, true);
        File.SetAttributes(Paths.HostsFile, attrs);
        Log.Write($"hosts 已从备份恢复：{Path.GetFileName(files[0])}");
        return files[0];
    }

    public static void FlushDns()
    {
        try
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = "ipconfig",
                Arguments = "/flushdns",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
            });
            p?.WaitForExit(5000);
            Log.Write("DNS 缓存已刷新");
        }
        catch (Exception ex)
        {
            Log.Write($"刷新 DNS 失败：{ex.Message}");
        }
    }
}
