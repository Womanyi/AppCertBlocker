using System;
using System.IO;

namespace AppCertBlocker.Core
{
    /// <summary>数据/日志/备份的存放位置。</summary>
    public static class AppPaths
    {
        public const string AppFolderName = "AppCertBlocker";

        /// <summary>数据根目录，默认 %ProgramData%\AppCertBlocker（测试时可改写）。</summary>
        public static string Root { get; set; } =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), AppFolderName);

        public static string RulesFile => Path.Combine(Root, "rules.json");
        public static string SettingsFile => Path.Combine(Root, "settings.json");
        public static string SrpStateFile => Path.Combine(Root, "srp-state.json");
        /// <summary>UI 请求后台服务「立即重新扫描当前进程」的触发文件。</summary>
        public static string RescanTriggerFile => Path.Combine(Root, "rescan.trigger");
        /// <summary>「受控停止」标记：存在时看门狗不会自动复活服务（界面停止服务 / 卸载时写入）。</summary>
        public static string WatchdogHoldFile => Path.Combine(Root, "watchdog.hold");
        public static string LogsDir => Path.Combine(Root, "logs");
        public static string TempDir => Path.Combine(Root, "temp");
        public static string BackupDir => Path.Combine(Root, "backup");

        public static void EnsureCreated()
        {
            Directory.CreateDirectory(Root);
            Directory.CreateDirectory(LogsDir);
            Directory.CreateDirectory(TempDir);
            Directory.CreateDirectory(BackupDir);
        }
    }
}
