using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace GhsniPc;

/// <summary>
/// v3：按官方 streamdump 样例的“反射”思路把发往 GitHub 网段 443 的连接转成本机入站连接：
/// 抓到的 SYN 交换源/目的地址后注入为“入站包”，由本地监听端口接住（原始目标 IP 就是连接的 peer），
/// 中继再走 ciadpi SOCKS 出去；对端回程包同样交换地址后注入回客户端，客户端完全无感。
/// </summary>
internal sealed class Redirector
{
    private readonly AppConfig _cfg;
    private readonly Action<string> _log;
    private readonly Dictionary<ushort, Flow> _byPort = new();
    private readonly Dictionary<(uint, ushort, uint, ushort), Flow> _byClient = new();
    private IntPtr _handle = IntPtr.Zero;
    private Thread? _recvThread;
    private CancellationTokenSource? _cts;
    private volatile bool _running;
    private readonly List<(uint Lo, uint Hi, string Text)> _ranges = new();

    public int Packets { get; private set; }
    public int ParseFails { get; private set; }
    public int Syns { get; private set; }
    public int Flows { get; private set; }
    public int Rewritten { get; private set; }
    public int UpstreamErrors { get; private set; }
    public int Skipped { get; private set; }
    public string LastError { get; private set; } = "";
    public bool Running => _running;

    private const uint OutboundBit = 1u << 17;
    private const uint LoopbackBit = 1u << 18;

    /// <summary>中继监听端口池：从 RelayPort 开始连续 100 个，每个连接占一个，避免同一目标 IP 的并发连接撞 4 元组。</summary>
    private const int FlowPortCount = 500;

    private sealed class Flow
    {
        public uint DstIp;
        public ushort DstPort;
        public uint ClientIp;
        public ushort ClientPort;
        public ushort FlowPort;
        public TcpListener Listener = null!;
        public DateTime Created = DateTime.Now;
        public DateTime LastActive = DateTime.Now;
    }

    public Redirector(AppConfig cfg, Action<string> log)
    {
        _cfg = cfg;
        _log = log;
    }

    /// <summary>CIDR 用标准大端数值算掩码（跟 WinDivert 过滤器里的点分写法一致）。</summary>
    public static (uint Lo, uint Hi) ParseCidr(string cidr)
    {
        string ipPart = cidr;
        int bits = 32;
        if (cidr.Contains('/'))
        {
            var parts = cidr.Split('/');
            ipPart = parts[0];
            bits = int.Parse(parts[1]);
        }
        uint ip = ToBigEndian(ipPart);
        uint mask = bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
        uint lo = ip & mask;
        uint hi = lo | ~mask;
        return (lo, hi);
    }

    private static uint ToBigEndian(string s)
    {
        var o = s.Split('.');
        uint v = 0;
        foreach (var part in o) v = (v << 8) | (uint)(byte.Parse(part));
        return v;
    }

    private static string FromBigEndian(uint v) => $"{v >> 24}.{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}";

    private bool InRanges(uint dstAddr)
    {
        foreach (var r in _ranges)
            if (dstAddr >= r.Lo && dstAddr <= r.Hi) return true;
        return false;
    }

    public string BuildFilter()
    {
        _ranges.Clear();
        foreach (var c in _cfg.RedirectCidrs)
        {
            try
            {
                var (lo, hi) = ParseCidr(c.Trim());
                _ranges.Add((lo, hi, c.Trim()));
            }
            catch (Exception ex)
            {
                _log($"网段 {c} 解析失败，跳过：{ex.Message}");
            }
        }
        if (_ranges.Count == 0) throw new InvalidOperationException("没有可用的重定向网段");

        var conds = _ranges.Select(r =>
            $"(ip.DstAddr >= {FromBigEndian(r.Lo)} and ip.DstAddr <= {FromBigEndian(r.Hi)})");

        // 去程：客户端发往 GitHub 网段 443 的包；回程：中继端口池里发出的包（源端口落在池内）
        return $"(outbound and ip and tcp and "
             + $"(tcp.DstPort == {_cfg.RedirectPort} and ({string.Join(" or ", conds)}) "
             + $"or (tcp.SrcPort >= {_cfg.RelayPort} and tcp.SrcPort < {_cfg.RelayPort + FlowPortCount})))";
    }

    public bool Start(bool dryRun = false)
    {
        if (_running) return true;
        try
        {
            string filter = BuildFilter();
            _log($"重定向过滤器：{filter}");

            ulong flags = dryRun ? Wd.FlagSniff : 0;
            _handle = Wd.WinDivertOpen(filter, Wd.LayerNetwork, 0, flags);
            if (_handle == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                LastError = $"WinDivert 打开失败：{DescribeError(err)}";
                _log(LastError);
                return false;
            }
            _log(dryRun ? "WinDivert 已打开（干跑：只统计不改包）" : "WinDivert 已打开");

            _cts = new CancellationTokenSource();
            _running = true;
            _recvThread = new Thread(() => RecvLoop(dryRun));
            _recvThread.IsBackground = true;
            _recvThread.Start();
            _ = Task.Run(() => SweepLoopAsync(_cts.Token));
            return true;
        }
        catch (Exception ex)
        {
            LastError = $"启动重定向失败：{ex.Message}";
            _log(LastError);
            Stop();
            return false;
        }
    }

    public void Stop()
    {
        _running = false;
        try { _cts?.Cancel(); } catch { }
        if (_handle != IntPtr.Zero)
        {
            Wd.WinDivertClose(_handle);
            _handle = IntPtr.Zero;
        }
        lock (_byPort)
        {
            foreach (var f in _byPort.Values) { try { f.Listener.Stop(); } catch { } }
            _byPort.Clear();
        }
        lock (_byClient) _byClient.Clear();
        _recvThread?.Join(2000);
        _recvThread = null;
        _log("重定向已停止");
    }

    private static string DescribeError(int code) => code switch
    {
        5 => "拒绝访问（需要管理员）",
        87 => "过滤器语法有误",
        1058 => "驱动服务被禁用或被杀软拦下（WinDivert 驱动没装上）",
        577 => "驱动签名校验失败",
        _ => $"错误码 {code}",
    };

    private void RecvLoop(bool dryRun)
    {
        var buf = new byte[65535];
        var addr = default(Wd.Address);
        while (_running)
        {
            if (!Wd.WinDivertRecv(_handle, buf, (uint)buf.Length, out uint len, ref addr))
            {
                if (!_running) break;
                int err = Marshal.GetLastWin32Error();
                if (err == 0 || err == 232) continue;
                _log($"收包失败：{err}");
                Thread.Sleep(20);
                continue;
            }
            Packets++;
            try
            {
                HandlePacket(buf, (int)len, ref addr, dryRun);
            }
            catch (Exception ex)
            {
                _log($"处理包出错：{ex.Message}");
            }
        }
    }

    /// <summary>命中过滤器但不需要改写时，必须原样送回去，否则等于丢包。</summary>
    private void PassThrough(byte[] p, int len, ref Wd.Address addr, bool dryRun)
    {
        if (dryRun) return;
        Wd.WinDivertSend(_handle, p, (uint)len, out _, ref addr);
    }

    /// <summary>交换地址后按“从网络进来”注入：清掉 outbound / loopback 位，保留网卡号。</summary>
    private bool InjectInbound(byte[] p, int len, ref Wd.Address addr)
    {
        addr.Flags &= ~(OutboundBit | LoopbackBit);
        Wd.WinDivertHelperCalcChecksums(p, (uint)len, ref addr, 0);
        return Wd.WinDivertSend(_handle, p, (uint)len, out _, ref addr);
    }

    private void HandlePacket(byte[] p, int len, ref Wd.Address addr, bool dryRun)
    {
        if (!Pkt.TryParseTcp(p, len, out _, out _, out uint src, out uint dst,
                             out ushort srcPort, out ushort dstPort, out byte flags))
        {
            ParseFails++;
            if (ParseFails <= 3) _log($"解析失败 len={len}");
            PassThrough(p, len, ref addr, dryRun);
            return;
        }

        if ((addr.Flags & OutboundBit) == 0) { PassThrough(p, len, ref addr, dryRun); return; }

        // 分支一：中继端口池发出的包（SYN-ACK、ACK、数据、FIN）→ 改回“来自 GitHub”交给客户端
        if (srcPort >= _cfg.RelayPort && srcPort < _cfg.RelayPort + FlowPortCount)
        {
            Flow? flow;
            lock (_byPort) flow = _byPort.GetValueOrDefault(srcPort);
            if (flow == null || src != flow.ClientIp || dst != flow.DstIp || dstPort != flow.DstPort)
            { PassThrough(p, len, ref addr, dryRun); return; }
            if (dryRun) { Rewritten++; return; }
            Pkt.SetSrc(p, flow.DstIp, flow.DstPort);
            Pkt.SetDst(p, flow.ClientIp, flow.ClientPort);
            flow.LastActive = DateTime.Now;
            if (InjectInbound(p, len, ref addr)) Rewritten++;
            if ((flags & (Pkt.FlagRst | Pkt.FlagFin)) != 0) DropFlow(flow);
            return;
        }

        // 分支二：客户端发往 GitHub 网段的包 → 交换后注入为本机入站包，由中继接住
        bool hit = dstPort == _cfg.RedirectPort && InRanges(Pkt.SwapEndian(dst));
        if (!hit) { PassThrough(p, len, ref addr, dryRun); return; }

        if ((flags & Pkt.FlagSyn) != 0 && (flags & Pkt.FlagAck) == 0) Syns++;

        Flow? f;
        lock (_byClient) f = _byClient.GetValueOrDefault((src, srcPort, dst, dstPort));
        if (f == null)
        {
            if ((flags & Pkt.FlagSyn) == 0 || (flags & Pkt.FlagAck) != 0) { PassThrough(p, len, ref addr, dryRun); return; }

            int pid = TcpOwner.PidFor(src, srcPort, force: true);
            if (pid > 0 && (TcpOwner.IsOwnProcess(pid) || TcpOwner.IsCiadpi(pid)))
            {
                Skipped++;
                PassThrough(p, len, ref addr, dryRun);   // 自家探测和 ciadpi 的上游连接原样放行
                return;
            }

            if (dryRun) { Rewritten++; return; }

            f = TryCreateFlow(src, srcPort, dst, dstPort);
            if (f == null) { PassThrough(p, len, ref addr, dryRun); return; }
            if (Flows <= 12) _log($"重定向 {Pkt.IpToString(src)}:{srcPort} → {Pkt.IpToString(dst)}:{dstPort}（本地端口 {f.FlowPort}，pid {pid}）");
        }

        // 反射：源 = 原始目标，目的 = 本机地址 + 该流的本地端口
        Pkt.SetSrc(p, f.DstIp, f.DstPort);
        Pkt.SetDst(p, f.ClientIp, f.FlowPort);
        f.LastActive = DateTime.Now;
        if (InjectInbound(p, len, ref addr)) Rewritten++;
    }

    private DateTime _winStart = DateTime.MinValue;
    private int _winCount;

    private Flow? TryCreateFlow(uint clientIp, ushort clientPort, uint dstIp, ushort dstPort)
    {
        // 每秒建流上限：正常浏览几十条足够；超过说明有回环/风暴，直接拒绝新建，避免把端口池吃光
        if ((DateTime.Now - _winStart).TotalSeconds >= 1) { _winStart = DateTime.Now; _winCount = 0; }
        if (++_winCount > 60)
        {
            Skipped++;
            if (_winCount == 61) _log("建流速率过高（>60/秒），暂停新建流");
            return null;
        }
        TcpListener? l = null;
        for (ushort p = (ushort)_cfg.RelayPort; p < _cfg.RelayPort + FlowPortCount; p++)
        {
            lock (_byPort) { if (_byPort.ContainsKey(p)) continue; }
            try
            {
                var t = new TcpListener(IPAddress.Any, p);
                t.Start(2);
                l = t;
                break;
            }
            catch { }
        }
        if (l == null) { _log("中继端口池已满，放弃这条连接"); return null; }

        var flow = new Flow
        {
            ClientIp = clientIp, ClientPort = clientPort,
            DstIp = dstIp, DstPort = dstPort,
            Listener = l, FlowPort = (ushort)((IPEndPoint)l.LocalEndpoint).Port,
        };
        lock (_byPort) _byPort[flow.FlowPort] = flow;
        lock (_byClient) _byClient[(clientIp, clientPort, dstIp, dstPort)] = flow;
        Flows++;
        _ = Task.Run(() => AcceptFlowAsync(flow));
        return flow;
    }

    private void DropFlow(Flow flow)
    {
        lock (_byPort) if (_byPort.TryGetValue(flow.FlowPort, out var x) && x == flow) _byPort.Remove(flow.FlowPort);
        lock (_byClient) if (_byClient.TryGetValue((flow.ClientIp, flow.ClientPort, flow.DstIp, flow.DstPort), out var y) && y == flow)
            _byClient.Remove((flow.ClientIp, flow.ClientPort, flow.DstIp, flow.DstPort));
        try { flow.Listener.Stop(); } catch { }
    }

    private async Task SweepLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(20), ct); } catch { return; }
            var cutoff = DateTime.Now.AddSeconds(-120);
            List<Flow> dead;
            lock (_byPort) dead = _byPort.Values.Where(f => f.LastActive < cutoff).ToList();
            foreach (var f in dead) DropFlow(f);
        }
    }

    private async Task AcceptFlowAsync(Flow flow)
    {
        TcpClient client;
        try
        {
            client = await flow.Listener.AcceptTcpClientAsync();
        }
        catch { return; }

        var ep = (IPEndPoint)client.Client.RemoteEndPoint!;
        if (Pkt.IpToPkt(ep.Address) != flow.DstIp || ep.Port != flow.DstPort)
        {
            _log($"中继收到的 peer 不是预期目标（{ep}），断开");
            try { client.Dispose(); } catch { }
            return;
        }

        _ = Task.Run(() => RelayAsync(client, flow, flow.Listener));
    }

    private async Task RelayAsync(TcpClient client, Flow flow, TcpListener listener)
    {
        CancellationToken ct = _cts?.Token ?? CancellationToken.None;
        TcpClient? up = null;
        try
        {
            up = await ConnectUpstreamAsync(flow.DstIp, flow.DstPort, ct);
            if (up == null)
            {
                UpstreamErrors++;
                _log($"上游连接失败 {Pkt.IpToString(flow.DstIp)}:{flow.DstPort}（端口 {flow.FlowPort}）");
                return;
            }

            var a = client.GetStream();
            var b = up.GetStream();
            var up1 = new long[1];
            var up2 = new long[1];
            var t1 = PumpAsync(a, b, ct, up1);
            var t2 = PumpAsync(b, a, ct, up2);
            await Task.WhenAny(t1, t2);
            _log($"中继 {flow.FlowPort} 结束：上行 {(up1[0] < 0 ? -up1[0] : up1[0])} 字节，下行 {(up2[0] < 0 ? -up2[0] : up2[0])} 字节");
        }
        catch (Exception ex)
        {
            _log($"中继出错：{ex.Message}");
        }
        finally
        {
            try { client.Dispose(); } catch { }
            try { up?.Dispose(); } catch { }
            DropFlow(flow);
        }
    }

    private static async Task PumpAsync(NetworkStream from, NetworkStream to, CancellationToken ct, long[] counter)
    {
        var buf = new byte[16384];
        try
        {
            while (true)
            {
                int n = await from.ReadAsync(buf, ct);
                if (n <= 0) break;
                counter[0] += n;
                await to.WriteAsync(buf.AsMemory(0, n), ct);
            }
        }
        catch { counter[0] = -Math.Abs(counter[0]) - 1; }
    }

    /// <summary>优先走本地 ciadpi SOCKS（带 TLS 分片），失败再直连。</summary>
    private async Task<TcpClient?> ConnectUpstreamAsync(uint dstIp, ushort dstPort, CancellationToken ct)
    {
        if (ProxyManager.IsRunning)
        {
            try
            {
                var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, _cfg.ProxyPort, ct);
                var s = c.GetStream();
                await s.WriteAsync(new byte[] { 5, 1, 0 }, ct);
                var rep = new byte[2];
                await ReadExactAsync(s, rep, ct);
                if (rep[0] != 5 || rep[1] != 0) throw new IOException("SOCKS 方法协商失败");

                var req = new byte[10];
                req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 1;
                req[4] = (byte)(dstIp & 0xFF);
                req[5] = (byte)((dstIp >> 8) & 0xFF);
                req[6] = (byte)((dstIp >> 16) & 0xFF);
                req[7] = (byte)((dstIp >> 24) & 0xFF);
                req[8] = (byte)(dstPort >> 8);
                req[9] = (byte)dstPort;
                await s.WriteAsync(req, ct);

                var r2 = new byte[10];
                await ReadExactAsync(s, r2, ct);
                if (r2[1] != 0) throw new IOException($"SOCKS 连接被拒（{r2[1]}）");
                return c;
            }
            catch (Exception ex)
            {
                _log($"SOCKS 上游失败，改直连：{ex.Message}");
            }
        }

        if (!ProxyManager.IsRunning)
            _log($"ciadpi 未运行，{Pkt.IpToString(dstIp)}:{dstPort} 退化为直连（SNI 被拦时仍会失败）");
        try
        {
            var c = new TcpClient();
            await c.ConnectAsync(new IPAddress(new[] { (byte)(dstIp & 0xFF), (byte)((dstIp >> 8) & 0xFF), (byte)((dstIp >> 16) & 0xFF), (byte)((dstIp >> 24) & 0xFF) }),
                                 dstPort, ct);
            return c;
        }
        catch (Exception ex)
        {
            _log($"直连上游失败：{ex.Message}");
            return null;
        }
    }

    private static async Task ReadExactAsync(NetworkStream s, byte[] buf, CancellationToken ct)
    {
        int got = 0;
        while (got < buf.Length)
        {
            int n = await s.ReadAsync(buf.AsMemory(got), ct);
            if (n <= 0) throw new IOException("连接提前关闭");
            got += n;
        }
    }
}

/// <summary>按本地端口查连接所属进程，用来跳过 ciadpi 自己发出的上游连接（否则会无限自抓）。</summary>
internal static class TcpOwner
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    private static Dictionary<(uint, ushort), int> _map = new();
    private static DateTime _at = DateTime.MinValue;
    private static readonly Dictionary<int, string> _names = new();

    private static void Refresh()
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
        if (size <= 0) return;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            uint rc = GetExtendedTcpTable(buf, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
            if (rc != 0) return;
            int count = Marshal.ReadInt32(buf);
            IntPtr row = IntPtr.Add(buf, 4);
            var map = new Dictionary<(uint, ushort), int>(count);
            for (int i = 0; i < count; i++, row = IntPtr.Add(row, 24))
            {
                uint localAddr = (uint)Marshal.ReadInt32(row, 4);
                uint localPortRaw = (uint)Marshal.ReadInt32(row, 8);
                int pid = Marshal.ReadInt32(row, 20);
                ushort port = (ushort)(((localPortRaw & 0xFF) << 8) | ((localPortRaw >> 8) & 0xFF));
                map[(localAddr, port)] = pid;
            }
            _map = map;
            _at = DateTime.Now;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    public static int PidFor(uint addr, ushort port, bool force = false)
    {
        if (force || (DateTime.Now - _at).TotalSeconds > 1) Refresh();
        return _map.GetValueOrDefault((addr, port), 0);
    }

    public static bool IsOwnProcess(int pid) => pid == Environment.ProcessId;

    public static bool IsCiadpi(int pid)
    {
        if (pid <= 0) return false;
        lock (_names)
        {
            if (!_names.TryGetValue(pid, out var name))
            {
                try { name = Process.GetProcessById(pid).ProcessName.ToLowerInvariant(); }
                catch { name = ""; }
                _names[pid] = name;
            }
            return name.Contains("ciadpi");
        }
    }
}
