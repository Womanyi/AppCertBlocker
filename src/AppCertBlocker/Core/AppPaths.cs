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
