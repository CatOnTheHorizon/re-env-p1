// MemWalk.cs — self-built guest memory walker (independent of pe-sieve).
// Usage: MemWalk.exe <pid> <outdir>
// Enumerates MEM_PRIVATE committed executable regions (RWX hunt), dumps them,
// lists threads whose start address is outside any loaded module (injected threads).
// Compiled with .NET Framework csc so it runs native and is immune to WDAC CLM.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

public class MemWalk
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr baseAddr, byte[] buffer, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] static extern int RtlAdjustPrivilege(int p, bool enable, bool currentThread, out bool old);

    [StructLayout(LayoutKind.Sequential)]
    public struct MBI
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern int VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, uint len);

    [DllImport("psapi.dll", SetLastError = true)]
    static extern bool EnumProcessModulesEx(IntPtr h, IntPtr[] mods, uint cb, out uint needed, uint filter);
    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern uint GetModuleFileNameEx(IntPtr h, IntPtr mod, StringBuilder name, uint cap);
    [DllImport("psapi.dll", SetLastError = true)]
    static extern bool GetModuleInformation(IntPtr h, IntPtr mod, out MODINFO info, uint cb);
    [StructLayout(LayoutKind.Sequential)]
    public struct MODINFO { public IntPtr lpBaseOfDll; public uint SizeOfImage; public IntPtr EntryPoint; }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenThread(uint access, bool inherit, int tid);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr h, int cls, out IntPtr info, int len, out int ret);
    [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();

    static string Sha256(byte[] data)
    {
        using (var sha = SHA256.Create())
        {
            var b = sha.ComputeHash(data);
            var sb = new StringBuilder(b.Length * 2);
            foreach (var x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }
    }

    public static int Main(string[] args)
    {
        if (args.Length < 2) { Console.WriteLine("usage: MemWalk <pid> <outdir>"); return 2; }
        int pid = int.Parse(args[0]);
        string outdir = args[1];
        bool old;
        RtlAdjustPrivilege(20, true, false, out old);   // SeDebugPrivilege
        Directory.CreateDirectory(outdir);

        IntPtr h = OpenProcess(0x0410, false, pid);     // VM_READ | QUERY_INFORMATION
        if (h == IntPtr.Zero) { Console.WriteLine("OPEN_FAIL " + Marshal.GetLastWin32Error()); return 3; }

        // module ranges
        var mods = new List<string>();
        var modRanges = new List<long[]>();
        var modNames = new List<string>();
        uint need;
        if (EnumProcessModulesEx(h, null, 0, out need, 3) && need > 0)
        {
            var arr = new IntPtr[need / IntPtr.Size];
            uint cb = (uint)(arr.Length * IntPtr.Size);
            if (EnumProcessModulesEx(h, arr, cb, out need, 3))
            {
                foreach (var m in arr)
                {
                    var sb = new StringBuilder(1024);
                    GetModuleFileNameEx(h, m, sb, 1024);
                    MODINFO mi;
                    if (GetModuleInformation(h, m, out mi, (uint)Marshal.SizeOf(typeof(MODINFO))))
                    {
                        modRanges.Add(new long[] { mi.lpBaseOfDll.ToInt64(), mi.SizeOfImage });
                        modNames.Add(sb.ToString());
                        mods.Add("{\"name\":\"" + sb.ToString().Replace("\\", "\\\\") + "\",\"base\":\"" +
                                 mi.lpBaseOfDll.ToInt64().ToString("x") + "\",\"size\":\"" + mi.SizeOfImage.ToString("x") + "\"}");
                    }
                }
            }
        }

        // walk committed executable private regions
        var regions = new List<string>();
        var regionRanges = new List<long[]>();
        long addr = 0; long maxAddr = 0x7FFFFFFEFFFF;
        int mbiSize = Marshal.SizeOf(typeof(MBI));
        while (addr < maxAddr)
        {
            MBI mbi;
            if (VirtualQueryEx(h, (IntPtr)addr, out mbi, (uint)mbiSize) == 0) break;
            long size = mbi.RegionSize.ToInt64();
            if (size <= 0) break;
            bool priv = mbi.Type == 0x20000;              // MEM_PRIVATE
            bool exec = (mbi.Protect & 0xF0) != 0 && mbi.Protect != 0x01;
            bool commit = mbi.State == 0x1000;
            if (priv && exec && commit && size <= 8 * 1024 * 1024)
            {
                var buf = new byte[size];
                IntPtr read;
                if (ReadProcessMemory(h, mbi.BaseAddress, buf, (IntPtr)size, out read) && read.ToInt64() > 0)
                {
                    long got = read.ToInt64();
                    var data = new byte[got];
                    Array.Copy(buf, data, got);
                    bool mz = got >= 2 && data[0] == 0x4D && data[1] == 0x5A;
                    string file = outdir + "\\region_" + mbi.BaseAddress.ToInt64().ToString("x") + ".bin";
                    File.WriteAllBytes(file, data);
                    regions.Add("{\"base\":\"" + mbi.BaseAddress.ToInt64().ToString("x") + "\",\"size\":" + got +
                                ",\"protect\":\"0x" + mbi.Protect.ToString("x2") + "\",\"has_mz\":" +
                                (mz ? "true" : "false") + ",\"sha256\":\"" + Sha256(data) + "\"}");
                    regionRanges.Add(new long[] { mbi.BaseAddress.ToInt64(), got });
                }
            }
            addr += size;
        }

        // thread start addresses vs module/region ranges
        var threadsOut = new List<string>();
        int threadsInMod = 0;
        IntPtr snap = CreateToolhelp32Snapshot(4, 0);   // TH32CS_SNAPTHREAD
        var te = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf(typeof(THREADENTRY32)) };
        if (Thread32First(snap, ref te))
        {
            do
            {
                if (te.th32OwnerProcessID != pid) continue;
                IntPtr th = OpenThread(0x0040, false, (int)te.th32ThreadID);   // THREAD_QUERY_INFORMATION
                if (th == IntPtr.Zero) { threadsOut.Add("{\"tid\":" + te.th32ThreadID + ",\"start\":\"OPEN_FAIL\"}"); continue; }
                IntPtr start;
                int ret;
                if (NtQueryInformationThread(th, 9, out start, IntPtr.Size, out ret) == 0)
                {
                    long sa = start.ToInt64();
                    bool inMod = false;
                    for (int i = 0; i < modRanges.Count; i++)
                        if (sa >= modRanges[i][0] && sa < modRanges[i][0] + modRanges[i][1]) { inMod = true; break; }
                    if (inMod) threadsInMod++;
                    else
                    {
                        string where = "unbacked";
                        for (int i = 0; i < regionRanges.Count; i++)
                            if (sa >= regionRanges[i][0] && sa < regionRanges[i][0] + regionRanges[i][1]) { where = "rwx_region"; break; }
                        threadsOut.Add("{\"tid\":" + te.th32ThreadID + ",\"start\":\"" + sa.ToString("x") + "\",\"where\":\"" + where + "\"}");
                    }
                }
                CloseHandle(th);
            } while (Thread32Next(snap, ref te));
        }
        CloseHandle(snap);
        CloseHandle(h);

        var json = new StringBuilder();
        json.Append("{\"pid\":" + pid + ",\"modules\":[" + string.Join(",", mods) + "]");
        json.Append(",\"rwx_private_regions\":[" + string.Join(",", regions) + "]");
        json.Append(",\"unbacked_threads\":[" + string.Join(",", threadsOut) + "],\"module_backed_threads\":" + threadsInMod + "}");
        File.WriteAllText(outdir + "\\manifest.json", json.ToString());
        Console.WriteLine("WALKER_DONE pid=" + pid + " regions=" + regions.Count + " unbacked_threads=" + threadsOut.Count);
        return 0;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [StructLayout(LayoutKind.Sequential)]
    public struct THREADENTRY32
    {
        public uint dwSize; public uint cntUsage; public uint th32ThreadID;
        public uint th32OwnerProcessID; public int tpBasePri; public int tpDeltaPri; public uint dwFlags;
    }
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern bool Thread32First(IntPtr snap, ref THREADENTRY32 te);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern bool Thread32Next(IntPtr snap, ref THREADENTRY32 te);
}
