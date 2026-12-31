using System;
using System.Collections.Generic;
using System.Linq;
using System.Web.Script.Serialization;

namespace AppCertBlocker.Models
{
    /// <summary>应用程序黑名单规则的匹配方式。</summary>
    public enum RuleKind
    {
        /// <summary>按可执行文件的完整路径（或目录前缀）匹配。</summary>
        Path = 0,
        /// <summary>按文件名匹配（不含目录）。</summary>
        FileName = 1,
        /// <summary>按文件内容的 SHA256 匹配（改名/移动后仍然命中）。</summary>
        Sha256 = 2
    }

    public sealed class AppRule
    {
        public string Id { get; set; } = "{" + Guid.NewGuid().ToString().ToUpperInvariant() + "}";
        public RuleKind Kind { get; set; } = RuleKind.Path;
        public string Value { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string? Publisher { get; set; }
        public string? SourceFile { get; set; }
        public bool Enabled { get; set; } = true;
        public DateTime CreatedAt { get; set; } = DateTime.Now;

        [ScriptIgnore]
        public string KindText => Kind switch
        {
            RuleKind.Path => "路径规则",
            RuleKind.FileName => "文件名规则",
            RuleKind.Sha256 => "SHA256 哈希",
            _ => Kind.ToString()
        };

        [ScriptIgnore]
        public bool SupportsSystemPolicy => Kind == RuleKind.Path;
    }

    public sealed class CertRule
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        /// <summary>SHA1 指纹（40 位十六进制，无空格，大写）。</summary>
        public string Thumbprint { get; set; } = "";
        /// <summary>SHA256 指纹（十六进制，大写）。</summary>
        public string Sha256 { get; set; } = "";
        public string Subject { get; set; } = "";
        public string Issuer { get; set; } = "";
        public string SerialNumber { get; set; } = "";
        public DateTime NotBefore { get; set; }
        public DateTime NotAfter { get; set; }
        /// <summary>证书 DER 原始字节（Base64），用于写入策略存储与恢复。</summary>
        public string RawBase64 { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public bool Enabled { get; set; } = true;
        /// <summary>该证书是否是由本软件加入「不受信任的证书」存储的（卸载/删除时只移除自己加入的）。</summary>
        public bool AddedToUntrustedStore { get; set; }
        public DateTime CreatedAt { get; set; } = DateTime.Now;
    }

    public sealed class RuleDatabase
    {
        public int Version { get; set; } = 1;
        public List<AppRule> AppRules { get; set; } = new();
        public List<CertRule> CertRules { get; set; } = new();
    }

    public sealed class AppSettings
    {
        public bool AgreementAccepted { get; set; }
        /// <summary>守护引擎（用户态实时拦截）开关。</summary>
        public bool GuardEnabled { get; set; } = true;
        /// <summary>检测到被拉黑进程时是否立即结束它（false = 仅记录日志）。</summary>
        public bool KillOnDetect { get; set; } = true;
        /// <summary>添加规则后，是否立即扫描并结束正在运行的相关进程。</summary>
        public bool TerminateRunningOnAdd { get; set; } = true;
        /// <summary>是否显示通知区域（托盘）图标。默认不显示（守护由后台服务承担），界面关闭即退出、服务继续工作。</summary>
        public bool ShowTrayIcon { get; set; } = false;
        /// <summary>关闭主窗口时是否最小化到托盘（托盘图标隐藏时无效）。</summary>
        public bool MinimizeToTray { get; set; } = true;
        /// <summary>启动时最小化到托盘。</summary>
        public bool StartMinimized { get; set; } = true;
        /// <summary>系统策略层（软件限制策略 SRP）开关。</summary>
        public bool SystemPolicyEnabled { get; set; } = false;
        /// <summary>界面主题：Dark / Light。</summary>
        public string Theme { get; set; } = "Dark";
        /// <summary>是否启用界面密码保护。默认关闭（默认不带密码）。</summary>
        public bool PasswordProtectionEnabled { get; set; } = false;
        /// <summary>自定义密码的 PBKDF2-SHA256 哈希（Base64）；为空表示未设置自定义密码。</summary>
        public string? CustomPasswordHash { get; set; }
        public string? CustomPasswordSalt { get; set; }
        public int CustomPasswordIterations { get; set; }
        /// <summary>自我防护：守护服务或看门狗被结束 / 停止后，由另一方在数秒内自动复活（默认开启）。</summary>
        public bool SelfProtectionEnabled { get; set; } = true;
    }

    public sealed class LogEntry
    {
        public DateTime Time { get; set; }
        public string Category { get; set; } = "";
        public string Message { get; set; } = "";

        [ScriptIgnore]
        public string TimeText => Time.ToString("HH:mm:ss");

        [ScriptIgnore]
        public string LineText => $"[{Time:yyyy-MM-dd HH:mm:ss}] [{Category}] {Message}";
    }

    /// <summary>系统策略层（SRP）启用前备份的原始状态，同时记录本软件写入的规则。</summary>
    public sealed class SrpState
    {
        public bool TopKeyExisted { get; set; }
        public uint? DefaultLevel { get; set; }
        public uint? PolicyScope { get; set; }
        public uint? TransparentEnabled { get; set; }
        public uint? AuthenticodeEnabled { get; set; }
        public bool ExecutableTypesExisted { get; set; }
        public string[]? ExecutableTypes { get; set; }
        public List<string> AppliedRuleIds { get; set; } = new List<string>();
        public List<string> AppliedCertThumbprints { get; set; } = new List<string>();
        public List<string> PreexistingCertThumbprints { get; set; } = new List<string>();
    }

    public sealed class ProcessInfoRow
    {
        public int Pid { get; set; }
        public string Name { get; set; } = "";
        public string Path { get; set; } = "";
        public string Display => $"{Name}  (PID {Pid})";
    }
}
