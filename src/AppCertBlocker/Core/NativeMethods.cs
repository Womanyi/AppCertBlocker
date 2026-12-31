using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace AppCertBlocker.Core
{
    /// <summary>进程枚举相关的 Win32 调用。</summary>
    public static class NativeMethods
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint flags, StringBuilder exeName, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr hProcess, out long creationTime, out long exitTime, out long kernelTime, out long userTime);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("psapi.dll", SetLastError = true)]
        private static extern bool EnumProcesses([Out] uint[] lpidProcess, int cb, out int lpcbNeeded);

        /// <summary>仅列出当前所有进程 ID（一次 API 调用，不打开任何进程，开销极小）。</summary>
        public static int[] EnumProcessIds()
        {
            int capacity = 1024;
            for (int attempt = 0; attempt < 8; attempt++)
            {
                var buffer = new uint[capacity];
                if (!EnumProcesses(buffer, buffer.Length * 4, out int needed)) return new int[0];
                int count = needed / 4;
                if (count < capacity)
                {
                    var result = new int[count];
                    for (int i = 0; i < count; i++) result[i] = (int)buffer[i];
                    return result;
                }
                capacity *= 2;
            }
            return new int[0];
        }

        public readonly struct ProcessSnapshot
        {
            public readonly int Pid;
            public readonly string Path;
            public readonly long CreationFileTime;
            public ProcessSnapshot(int pid, string path, long creation) { Pid = pid; Path = path; CreationFileTime = creation; }
        }

        public static List<ProcessSnapshot> EnumerateProcesses()
        {
            var result = new List<ProcessSnapshot>(128);
            Process[] processes;
            try { processes = Process.GetProcesses(); }
            catch { return result; }
            foreach (var p in processes)
            {
                int pid = 0;
                try { pid = p.Id; } catch { }
                p.Dispose();
                if (pid <= 0) continue;
                if (TryGetProcessInfo(pid, out string path, out long creation))
                    result.Add(new ProcessSnapshot(pid, path, creation));
            }
            return result;
        }

        public static bool TryGetProcessInfo(int pid, out string path, out long creation)
        {
            path = "";
            creation = 0;
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return false;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                if (!QueryFullProcessImageNameW(h, 0, sb, ref size)) return false;
                path = sb.ToString();
                if (string.IsNullOrEmpty(path)) return false;
                GetProcessTimes(h, out creation, out _, out _, out _);
                return true;
            }
            finally
            {
                CloseHandle(h);
            }
        }
    }
}
