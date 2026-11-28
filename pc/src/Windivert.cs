using System.Runtime.InteropServices;

namespace GhsniPc;

/// <summary>WinDivert 的最小 P/Invoke 封装（只用到抓包、改包、放行）。</summary>
internal static class Wd
{
    public const int LayerNetwork = 0;
    public const ulong FlagSniff = 0x0001;

    /// <summary>WinDivert 的地址结构在 x64 上是 64 字节，这里按不透明字节块使用。</summary>
    [StructLayout(LayoutKind.Sequential, Size = 64)]
    public struct Address
    {
        public long Timestamp;
        public uint Flags;
        public uint Reserved1;
        public uint IfIdx;
        public uint SubIfIdx;
    }

    [DllImport("WinDivert.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    public static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);

    [DllImport("WinDivert.dll", SetLastError = true)]
    public static extern bool WinDivertRecv(IntPtr handle, byte[] packet, uint packetLen,
                                            out uint recvLen, ref Address addr);

    [DllImport("WinDivert.dll", SetLastError = true)]
    public static extern bool WinDivertSend(IntPtr handle, byte[] packet, uint packetLen,
                                            out uint sendLen, ref Address addr);

    [DllImport("WinDivert.dll", SetLastError = true)]
    public static extern bool WinDivertClose(IntPtr handle);

    [DllImport("WinDivert.dll", SetLastError = true)]
    public static extern uint WinDivertHelperCalcChecksums(byte[] packet, uint packetLen,
                                                           ref Address addr, ulong flags);
}

/// <summary>IPv4 / TCP 头的最小解析（够改写地址和端口就行）。</summary>
internal static class Pkt
{
    public const byte ProtoTcp = 6;

    public const byte FlagFin = 0x01;
    public const byte FlagSyn = 0x02;
    public const byte FlagRst = 0x04;
    public const byte FlagAck = 0x10;

    public static bool TryParseTcp(byte[] p, int len, out int ipOff, out int tcpOff,
                                   out uint src, out uint dst, out ushort srcPort, out ushort dstPort,
                                   out byte tcpFlags)
    {
        ipOff = 0; tcpOff = 0; src = 0; dst = 0; srcPort = 0; dstPort = 0; tcpFlags = 0;
        if (len < 40) return false;
        if ((p[0] & 0xF0) != 0x40) return false;             // 只处理 IPv4
        int ihl = (p[0] & 0x0F) * 4;
        if (ihl < 20 || len < ihl + 20) return false;
        if (p[9] != ProtoTcp) return false;
        if ((p[6] & 0x3F) != 0 || p[7] != 0) return false;   // MF/分片偏移非零，不碰

        src = ReadU32(p, 12);
        dst = ReadU32(p, 16);
        tcpOff = ihl;
        srcPort = ReadU16BE(p, ihl);
        dstPort = ReadU16BE(p, ihl + 2);
        int doff = (p[ihl + 12] >> 4) * 4;
        if (doff < 20) return false;
        tcpFlags = p[ihl + 13];
        return true;
    }

    public static void SetDst(byte[] p, uint ip, ushort port)
    {
        WriteU32(p, 16, ip);
        WriteU16BE(p, (p[0] & 0x0F) * 4 + 2, port);
    }

    public static void SetSrc(byte[] p, uint ip, ushort port)
    {
        WriteU32(p, 12, ip);
        WriteU16BE(p, (p[0] & 0x0F) * 4, port);
    }

    public static uint ReadU32(byte[] p, int o) =>
        (uint)(p[o] | (p[o + 1] << 8) | (p[o + 2] << 16) | (p[o + 3] << 24));

    public static ushort ReadU16(byte[] p, int o) => (ushort)(p[o] | (p[o + 1] << 8));

    /// <summary>TCP 端口是网络字节序，单独一套读写。</summary>
    public static ushort ReadU16BE(byte[] p, int o) => (ushort)((p[o] << 8) | p[o + 1]);

    public static void WriteU16BE(byte[] p, int o, ushort v)
    {
        p[o] = (byte)(v >> 8); p[o + 1] = (byte)v;
    }

    public static void WriteU32(byte[] p, int o, uint v)
    {
        p[o] = (byte)v; p[o + 1] = (byte)(v >> 8); p[o + 2] = (byte)(v >> 16); p[o + 3] = (byte)(v >> 24);
    }

    public static void WriteU16(byte[] p, int o, ushort v)
    {
        p[o] = (byte)v; p[o + 1] = (byte)(v >> 8);
    }

    public static string IpToString(uint ip) => $"{ip & 0xFF}.{(ip >> 8) & 0xFF}.{(ip >> 16) & 0xFF}.{(ip >> 24) & 0xFF}";

    public static uint IpFromString(string s)
    {
        var parts = s.Split('.');
        uint v = 0;
        for (int i = 3; i >= 0; i--) v = (v << 8) | (uint)(byte.Parse(parts[i]));
        return v;
    }

    /// <summary>把 IPAddress 转成本文件里用的“小端”uint 表示（与 ReadU32 一致）。</summary>
    public static uint IpToPkt(System.Net.IPAddress a)
    {
        var b = a.GetAddressBytes();
        return (uint)b[0] | ((uint)b[1] << 8) | ((uint)b[2] << 16) | ((uint)b[3] << 24);
    }

    /// <summary>大小端互换，用于把包里的 IP 拿去和 CIDR 的数值范围比较。</summary>
    public static uint SwapEndian(uint v) =>
        (v << 24) | ((v & 0x0000FF00) << 8) | ((v >> 8) & 0x0000FF00) | (v >> 24);
}
