using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AppCertBlocker.Core
{
    public enum GuardServiceState
    {
        NotInstalled = 0,
        Stopped,
        Running,
        StartPending,
        StopPending,
        Paused,
        Unknown
    }

    /// <summary>守护服务的安装、启动、停止、卸载与状态查询（内部名称 AppCertBlockerSvc）。</summary>
    public static class GuardServiceManager
    {
        public const string ServiceName = "AppCertBlockerSvc";
        public const string DisplayName = "AppCertBlocker 守护服务";

        public static GuardServiceState QueryState()
        {
            try
            {
                using var sc = new ServiceController(ServiceName);
                switch (sc.Status)
                {
                    case ServiceControllerStatus.Running: return GuardServiceState.Running;
                    case ServiceControllerStatus.Stopped: return GuardServiceState.Stopped;
                    case ServiceControllerStatus.StartPending: return GuardServiceState.StartPending;
                    case ServiceControllerStatus.StopPending: return GuardServiceState.StopPending;
                    case ServiceControllerStatus.Paused: return GuardServiceState.Paused;
                    case ServiceControllerStatus.ContinuePending: return GuardServiceState.StartPending;
                    case ServiceControllerStatus.PausePending: return GuardServiceState.StopPending;
                    default: return GuardServiceState.Unknown;
                }
            }
            catch (InvalidOperationException) { return GuardServiceState.NotInstalled; }
            catch { return GuardServiceState.Unknown; }
        }

        public static string Describe(GuardServiceState state)
        {
            switch (state)
            {
                case GuardServiceState.Running: return "运行中";
                case GuardServiceState.Stopped: return "已停止";
                case GuardServiceState.StartPending: return "正在启动…";
                case GuardServiceState.StopPending: return "正在停止…";
                case GuardServiceState.Paused: return "已暂停";
                case GuardServiceState.NotInstalled: return "未安装";
                default: return "状态未知（可能缺少权限）";
            }
        }

        /// <summary>安装（或更新）并启动守护服务。服务指向当前运行的可执行文件，开机自动启动。</summary>
        public static (bool ok, string message) InstallOrUpdateAndStart()
        {
            if (!SrpPolicyManager.IsAdministrator())
                return (false, "安装守护服务需要管理员权限。");
            string exe = Compat.ExecutablePath();
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
                return (false, "无法确定当前程序路径，安装失败。");

            GuardServiceState state = QueryState();
            bool exists = state != GuardServiceState.NotInstalled;
            if (exists && (state == GuardServiceState.Running || state == GuardServiceState.StartPending))
            {
                StopCore(out _);
                Thread.Sleep(500);
            }

            string binValue = "\"" + exe + "\" --service";
            (int code, string output) result;
            if (!exists)
            {
                result = RunSc("create " + ServiceName + " binPath= \"" + binValue.Replace("\"", "\\\"") + "\" start= auto DisplayName= " + Compat.QuoteArg(DisplayName));
                if (result.code != 0 && QueryState() == GuardServiceState.NotInstalled)
                    return (false, "创建守护服务失败：" + FirstLine(result.output));
                RunSc("description " + ServiceName + " " + Compat.QuoteArg("AppCertBlocker 应用与证书黑名单后台守护服务：开机自动启动，实时拦截命中规则的进程。"));
                RunSc("failure " + ServiceName + " reset= 86400 actions= restart/5000/restart/5000/restart/5000");
            }
            else
            {
                result = RunSc("config " + ServiceName + " binPath= \"" + binValue.Replace("\"", "\\\"") + "\" start= auto DisplayName= " + Compat.QuoteArg(DisplayName));
                if (result.code != 0)
                    return (false, "更新守护服务配置失败：" + FirstLine(result.output));
            }
            var started = StartCore();
            if (!started.ok) return (false, started.message);
            return (true, "守护服务已安装/更新并启动（开机自动启动），指向：" + exe);
        }

        public static (bool ok, string message) Start()
        {
            if (!SrpPolicyManager.IsAdministrator()) return (false, "启动守护服务需要管理员权限。");
            return StartCore();
        }

        private static (bool ok, string message) StartCore()
        {
            try
            {
                using var sc = new ServiceController(ServiceName);
                ServiceControllerStatus st = sc.Status;
                if (st == ServiceControllerStatus.Running) return (true, "守护服务已在运行。");
                if (st == ServiceControllerStatus.StartPending)
                {
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
                    return (true, "守护服务已启动。");
                }
                if (st == ServiceControllerStatus.StopPending) sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                return (true, "守护服务已启动。");
            }
            catch (Exception ex)
            {
                return (false, "启动守护服务失败：" + ex.Message);
            }
        }

        public static (bool ok, string message) Stop()
        {
            if (!SrpPolicyManager.IsAdministrator()) return (false, "停止守护服务需要管理员权限。");
            return StopCore(out string message) ? (true, message) : (false, message);
        }

        private static bool StopCore(out string message)
        {
            try
            {
                if (QueryState() == GuardServiceState.NotInstalled) { message = "守护服务未安装。"; return true; }
                using var sc = new ServiceController(ServiceName);
                if (sc.Status == ServiceControllerStatus.Stopped) { message = "守护服务已停止。"; return true; }
                if (sc.Status != ServiceControllerStatus.StopPending) sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25));
                message = "守护服务已停止。";
                return true;
            }
            catch (Exception ex)
            {
                message = "停止守护服务失败：" + ex.Message;
                return false;
            }
        }

        /// <summary>停止并删除守护服务。</summary>
        public static (bool ok, string message) Remove()
        {
            if (!SrpPolicyManager.IsAdministrator()) return (false, "移除守护服务需要管理员权限。");
            try
            {
                if (QueryState() == GuardServiceState.NotInstalled) return (true, "守护服务未安装。");
                if (!StopCore(out string stopMsg)) return (false, stopMsg);
                Thread.Sleep(300);
                var result = RunSc("delete " + ServiceName);
                if (result.code != 0 && QueryState() != GuardServiceState.NotInstalled)
                    return (false, "删除守护服务失败：" + FirstLine(result.output));
                return (true, "守护服务已停止并移除。");
            }
            catch (Exception ex)
            {
                return (false, "移除守护服务失败：" + ex.Message);
            }
        }

        /// <summary>通知后台服务立即重新扫描当前进程（由 UI 在添加规则且开启「立即结束运行中的匹配进程」时写入触发文件）。</summary>
        public static void RequestRescan()
        {
            try
            {
                Directory.CreateDirectory(AppPaths.Root);
                File.WriteAllText(AppPaths.RescanTriggerFile, DateTime.UtcNow.Ticks.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        private static (int code, string output) RunSc(string arguments)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "sc.exe",
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.Default,
                    StandardErrorEncoding = Encoding.Default
                };
                using var p = Process.Start(psi);
                if (p == null) return (-1, "无法启动 sc.exe");
                string stdout = p.StandardOutput.ReadToEnd();
                string stderr = p.StandardError.ReadToEnd();
                if (!p.WaitForExit(30000)) { try { p.Kill(); } catch { } return (-1, "sc.exe 超时"); }
                return (p.ExitCode, stdout + stderr);
            }
            catch (Exception ex) { return (-1, ex.Message); }
        }

        private static string FirstLine(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return "";
            foreach (string line in text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = line.Trim();
                if (t.Length > 0) return t;
            }
            return "";
        }
    }
}
