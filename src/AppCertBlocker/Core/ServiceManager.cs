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

    /// <summary>
    /// 守护服务（AppCertBlockerSvc）与看门狗服务（AppCertBlockerWatchdog）的安装、启动、停止、卸载与状态查询。
    /// 两个服务均以 LocalSystem（系统最高用户态权限）运行、开机自启，并配置 SCM 故障恢复（被结束后自动重启）；
    /// 两者互为看门狗：任一被结束/被停止（非受控停止）后，另一方会在数秒内把它拉起。
    /// </summary>
    public static class GuardServiceManager
    {
        public const string ServiceName = "AppCertBlockerSvc";
        public const string DisplayName = "AppCertBlocker 守护服务";
        public const string WatchdogServiceName = "AppCertBlockerWatchdog";
        public const string WatchdogDisplayName = "AppCertBlocker 守护看门狗（自动复活）";

        public static GuardServiceState QueryState() => QueryServiceState(ServiceName);
        public static GuardServiceState QueryWatchdogState() => QueryServiceState(WatchdogServiceName);

        private static GuardServiceState QueryServiceState(string name)
        {
            try
            {
                using var sc = new ServiceController(name);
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

        /// <summary>写「受控停止」标记：存在时看门狗不会自动复活服务。</summary>
        public static void WriteHold()
        {
            try
            {
                Directory.CreateDirectory(AppPaths.Root);
                File.WriteAllText(AppPaths.WatchdogHoldFile, DateTime.UtcNow.Ticks.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        /// <summary>清除「受控停止」标记：恢复自动复活。</summary>
        public static void ClearHold()
        {
            try { if (File.Exists(AppPaths.WatchdogHoldFile)) File.Delete(AppPaths.WatchdogHoldFile); } catch { }
        }

        /// <summary>安装（或更新）并启动守护服务与看门狗服务。两者均指向当前运行的可执行文件，开机自动启动。</summary>
        public static (bool ok, string message) InstallOrUpdateAndStart()
        {
            if (!SrpPolicyManager.IsAdministrator())
                return (false, "安装守护服务需要管理员权限。");
            string exe = Compat.ExecutablePath();
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
                return (false, "无法确定当前程序路径，安装失败。");

            try { ClearHold(); } catch { }
            // 覆盖安装前先停止旧服务，避免 exe 被占用
            StopServiceQuietly(WatchdogServiceName);
            StopServiceQuietly(ServiceName);

            var guard = InstallOrUpdateService(exe,
                ServiceName, DisplayName, "--service",
                "AppCertBlocker 应用与证书黑名单后台守护服务：以 LocalSystem 运行、开机自启，实时拦截命中规则的进程；异常结束后自动复活。");
            if (!guard.ok) return guard;
            var watch = InstallOrUpdateService(exe,
                WatchdogServiceName, WatchdogDisplayName, "--watchdog",
                "AppCertBlocker 看门狗服务：监视守护服务，被结束或停止后数秒内自动复活；与守护服务互为看门狗。");
            if (!watch.ok) return watch;

            var w = StartCore(WatchdogServiceName);
            var g = StartCore(ServiceName);
            if (!g.ok) return g;
            if (!w.ok) return (false, g.message + " 但看门狗启动失败：" + w.message);
            return (true, "守护服务与看门狗服务已安装/更新并启动（开机自启，LocalSystem），指向：" + exe);
        }

        private static (bool ok, string message) InstallOrUpdateService(string exe, string name, string displayName, string arg, string description)
        {
            GuardServiceState state = QueryServiceState(name);
            bool exists = state != GuardServiceState.NotInstalled;
            string binValue = "\"" + exe + "\" " + arg;
            string config = "binPath= \"" + binValue.Replace("\"", "\\\"") + "\" start= auto DisplayName= " + Compat.QuoteArg(displayName);
            (int code, string output) result;
            if (!exists)
            {
                result = RunSc("create " + name + " " + config);
                if (result.code != 0 && QueryServiceState(name) == GuardServiceState.NotInstalled)
                    return (false, "创建服务 " + name + " 失败：" + FirstLine(result.output));
            }
            else
            {
                result = RunSc("config " + name + " " + config);
                if (result.code != 0)
                    return (false, "更新服务 " + name + " 配置失败：" + FirstLine(result.output));
            }
            RunSc("description " + name + " " + Compat.QuoteArg(description));
            // SCM 故障恢复：无论崩溃还是被强制结束（非零退出码），2 秒后自动重启
            RunSc("failure " + name + " reset= 86400 actions= restart/2000/restart/2000/restart/2000/restart/5000/restart/10000");
            RunSc("failureflag " + name + " 1");
            return (true, "");
        }

        /// <summary>启动守护服务（同时启动看门狗，若已安装）；清除受控停止标记。</summary>
        public static (bool ok, string message) Start()
        {
            if (!SrpPolicyManager.IsAdministrator()) return (false, "启动守护服务需要管理员权限。");
            ClearHold();
            var g = StartCore(ServiceName);
            if (!g.ok) return g;
            if (QueryWatchdogState() != GuardServiceState.NotInstalled)
            {
                var w = StartCore(WatchdogServiceName);
                if (!w.ok) return (true, "守护服务已启动，但看门狗启动失败：" + w.message);
            }
            return (true, "守护服务已启动。");
        }

        /// <summary>仅启动守护服务（供看门狗自动复活使用，不会写 hold 标记）。</summary>
        public static (bool ok, string message) StartGuard() => StartCore(ServiceName);

        /// <summary>仅启动看门狗服务（供守护服务互为看门狗使用）。</summary>
        public static (bool ok, string message) StartWatchdog()
        {
            if (!SrpPolicyManager.IsAdministrator()) return (false, "启动看门狗需要管理员权限。");
            return StartCore(WatchdogServiceName);
        }

        private static (bool ok, string message) StartCore(string name)
        {
            try
            {
                using var sc = new ServiceController(name);
                ServiceControllerStatus st = sc.Status;
                if (st == ServiceControllerStatus.Running) return (true, "服务已在运行：" + name);
                if (st == ServiceControllerStatus.StartPending)
                {
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
                    return (true, "服务已启动：" + name);
                }
                if (st == ServiceControllerStatus.StopPending) sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                return (true, "服务已启动：" + name);
            }
            catch (Exception ex)
            {
                return (false, "启动服务 " + name + " 失败：" + ex.Message);
            }
        }

        /// <summary>受控停止：写入 hold 标记后停止守护与看门狗服务，不会触发自动复活。</summary>
        public static (bool ok, string message) Stop()
        {
            if (!SrpPolicyManager.IsAdministrator()) return (false, "停止守护服务需要管理员权限。");
            WriteHold();
            bool ok = true;
            string msg = "";
            if (!StopCore(ServiceName, out string gm)) { ok = false; msg = gm; }
            if (!StopCore(WatchdogServiceName, out string wm)) { ok = false; msg += " " + wm; }
            if (!ok) return (false, msg.Trim());
            return (true, "守护服务与看门狗服务已停止（受控停止，不会自动复活；启动服务或重启系统后恢复）。");
        }

        private static void StopServiceQuietly(string name)
        {
            try
            {
                using var sc = new ServiceController(name);
                if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                {
                    if (sc.Status == ServiceControllerStatus.StartPending) sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
                    sc.Stop();
                    try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } catch { }
                }
            }
            catch { }
        }

        private static bool StopCore(string name, out string message)
        {
            try
            {
                GuardServiceState state = QueryServiceState(name);
                if (state == GuardServiceState.NotInstalled) { message = "服务未安装：" + name; return true; }
                using var sc = new ServiceController(name);
                if (sc.Status == ServiceControllerStatus.Stopped) { message = "服务已停止：" + name; return true; }
                if (sc.Status != ServiceControllerStatus.StopPending) sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25));
                message = "服务已停止：" + name;
                return true;
            }
            catch (Exception ex)
            {
                message = "停止服务 " + name + " 失败：" + ex.Message;
                return false;
            }
        }

        /// <summary>受控停止并删除守护服务与看门狗服务。</summary>
        public static (bool ok, string message) Remove()
        {
            if (!SrpPolicyManager.IsAdministrator()) return (false, "移除守护服务需要管理员权限。");
            try
            {
                if (QueryServiceState(ServiceName) == GuardServiceState.NotInstalled
                    && QueryWatchdogState() == GuardServiceState.NotInstalled)
                {
                    ClearHold();
                    return (true, "守护服务未安装。");
                }
                WriteHold();
                StopCore(WatchdogServiceName, out _);
                StopCore(ServiceName, out _);
                bool a = DeleteService(WatchdogServiceName);
                bool b = DeleteService(ServiceName);
                ClearHold();
                if (!a || !b) return (false, "删除服务失败，请确认已以管理员身份运行。");
                return (true, "守护服务与看门狗服务已停止并移除。");
            }
            catch (Exception ex)
            {
                return (false, "移除守护服务失败：" + ex.Message);
            }
        }

        private static bool DeleteService(string name)
        {
            if (QueryServiceState(name) == GuardServiceState.NotInstalled) return true;
            RunSc("delete " + name);
            for (int i = 0; i < 10; i++)
            {
                if (QueryServiceState(name) == GuardServiceState.NotInstalled) return true;
                Thread.Sleep(300);
            }
            return QueryServiceState(name) == GuardServiceState.NotInstalled;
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
