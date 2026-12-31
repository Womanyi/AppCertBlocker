using System;
using System.Collections.Generic;
using System.IO;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// 关键系统进程 / 目录的保护清单：守护引擎不会结束它们，也不允许对它们创建规则。
    /// 这是为了防止误操作把系统锁死。
    /// </summary>
    public static class ProtectedProcesses
    {
        private static readonly HashSet<string> ProtectedNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "system", "idle", "registry", "memory compression", "smss", "csrss", "wininit", "winlogon",
            "services", "lsass", "lsaiso", "lsm", "svchost", "spoolsv", "dwm", "explorer", "taskhostw",
            "sihost", "ctfmon", "runtimebroker", "shellexperiencehost", "startmenuexperiencehost",
            "searchhost", "searchapp", "fontdrvhost", "wudfhost", "dllhost", "conhost", "sppsvc",
            "securityhealthservice", "msmpeng", "nissrv", "trustedinstaller", "tiworker", "wuauclt",
            "appcertblocker"
        };

        public static bool IsProtectedProcessName(string? fileName)
        {
            if (string.IsNullOrWhiteSpace(fileName)) return true;
            string n = fileName.Trim();
            if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) n = n.Substring(0, n.Length - 4);
            return ProtectedNames.Contains(n);
        }

        public static string Normalize(string path)
        {
            string p = path.Trim().Trim('"');
            try { p = Path.GetFullPath(p); } catch { }
            if (p.Length > 3) p = p.TrimEnd('\\', '/');
            return p;
        }

        public static bool IsUnder(string path, string directory)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(directory)) return false;
            string p = Normalize(path);
            string d = Normalize(directory);
            if (d.Length == 0) return false;
            return string.Equals(p, d, StringComparison.OrdinalIgnoreCase)
                || p.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>守护引擎层面：安装目录和 Windows 目录内的进程一律不碰。</summary>
        public static bool IsShieldedProcessPath(string? path, string appDir)
        {
            if (string.IsNullOrWhiteSpace(path)) return true;
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrEmpty(win) && IsUnder(path, win)) return true;
            if (!string.IsNullOrEmpty(appDir) && IsUnder(path, appDir)) return true;
            return false;
        }

        /// <summary>创建规则时：拒绝会危及系统或本软件自身的路径 / 目录 / 其它程序。</summary>
        public static bool IsProtectedTarget(string pathValue, string appDir)
        {
            if (string.IsNullOrWhiteSpace(pathValue)) return true;
            string raw = pathValue.Trim();
            bool isDirRule = raw.EndsWith("\\") || raw.EndsWith("/");
            string p = Normalize(raw);
            if (p.Length <= 3) return true; // 盘符根目录
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrEmpty(win) && IsUnder(p, win)) return true;
            if (IsUnder(p, appDir)) return true;

            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            foreach (string root in new[] { pf, pf86 })
            {
                if (!string.IsNullOrEmpty(root) && string.Equals(p, Normalize(root), StringComparison.OrdinalIgnoreCase)) return true;
            }
            string prof = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(prof) && string.Equals(p, Normalize(prof), StringComparison.OrdinalIgnoreCase)) return true;
            string? users = Path.GetDirectoryName(prof);
            if (!string.IsNullOrEmpty(users) && string.Equals(p, Normalize(users), StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(p, Normalize(AppPaths.Root), StringComparison.OrdinalIgnoreCase)) return true;

            // 目录规则：把整个工作区/运行库目录拉黑也会危及自身运行环境
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            if (IsUnder(baseDir, p) || IsUnder(AppPaths.Root, p) || IsUnder(win, p)) return true;

            // 非目录规则：文件名若属于受保护进程则拒绝
            if (!isDirRule && IsProtectedProcessName(Path.GetFileName(p))) return true;
            return false;
        }
    }
}
