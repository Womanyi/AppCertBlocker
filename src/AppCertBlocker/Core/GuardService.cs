using System;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using AppCertBlocker.Models;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// Windows 守护服务宿主：以 LocalSystem（系统最高用户态权限）身份在后台运行守护引擎，
    /// 不需要用户登录界面或托盘图标。由 SCM 以 "AppCertBlocker.exe --service" 启动。
    /// </summary>
    public sealed class GuardWindowsService : ServiceBase
    {
        private GuardHost? _host;
        private LogService? _log;

        public GuardWindowsService()
        {
            ServiceName = GuardServiceManager.ServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            try
            {
                AppPaths.EnsureCreated();
                // 服务正常启动（包括开机自启）时清除「受控停止」标记，恢复自动复活保护
                GuardServiceManager.ClearHold();
                _log = new LogService(AppPaths.LogsDir);
                _host = new GuardHost(AppPaths.RulesFile, AppPaths.SettingsFile, AppContext.BaseDirectory.TrimEnd('\\'), _log);
                _host.Start();
                _log.Write("服务", "守护服务已启动：后台轮询守护引擎开始工作（LocalSystem）。");
            }
            catch (Exception ex)
            {
                try { _log?.Write("服务", "守护服务启动失败：" + ex.Message); } catch { }
                throw;
            }
        }

        protected override void OnStop()
        {
            try { _log?.Write("服务", "守护服务正在停止。"); } catch { }
            try { _host?.Dispose(); } catch { }
            _host = null;
            try { _log?.Write("服务", "守护服务已停止。"); } catch { }
        }

        protected override void OnShutdown()
        {
            OnStop();
            base.OnShutdown();
        }
    }

    /// <summary>
    /// 看门狗服务（AppCertBlockerWatchdog，LocalSystem，开机自启）：
    /// 每约 2 秒检查一次守护服务，如果它被结束 / 被停止（例如在任务管理器里）且不是受控停止、
    /// 且「自动复活」开启，就立即把它重新启动。守护服务也会反过来照看看门狗，两者互为看门狗。
    /// </summary>
    public sealed class WatchdogWindowsService : ServiceBase
    {
        private CancellationTokenSource? _cts;
        private Task? _task;
        private LogService? _log;

        public WatchdogWindowsService()
        {
            ServiceName = GuardServiceManager.WatchdogServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            AppPaths.EnsureCreated();
            _log = new LogService(AppPaths.LogsDir);
            _log.Write("看门狗", "看门狗服务已启动（LocalSystem）：守护服务被结束/停止后将在数秒内自动复活。");
            _cts = new CancellationTokenSource();
            _task = Task.Run(() => LoopAsync(_cts.Token));
        }

        protected override void OnStop()
        {
            try { _cts?.Cancel(); } catch { }
            try { _task?.Wait(3000); } catch { }
            _log?.Write("看门狗", "看门狗服务已停止。");
        }

        protected override void OnShutdown()
        {
            OnStop();
            base.OnShutdown();
        }

        private async Task LoopAsync(CancellationToken ct)
        {
            DateTime settingsStamp = DateTime.MinValue;
            AppSettings settings = new AppSettings();
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    if (!File.Exists(AppPaths.WatchdogHoldFile))
                    {
                        // 只在 settings.json 变化时重新解析（降低空闲 CPU / I/O）
                        DateTime st = Stamp(AppPaths.SettingsFile);
                        if (st != settingsStamp)
                        {
                            settingsStamp = st;
                            settings = JsonFile.Load(AppPaths.SettingsFile, () => new AppSettings());
                        }
                        if (settings.SelfProtectionEnabled)
                        {
                            GuardServiceState guard = GuardServiceManager.QueryState();
                            if (guard == GuardServiceState.Stopped)
                            {
                                var res = GuardServiceManager.StartGuard();
                                if (res.ok) _log?.Write("看门狗", "检测到守护服务已停止，已自动复活。");
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _log?.Write("看门狗", "看门狗循环出错：" + ex.Message);
                }
                try { await Task.Delay(2000, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private static DateTime Stamp(string path)
        {
            try { return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : DateTime.MinValue; }
            catch { return DateTime.MinValue; }
        }
    }

    /// <summary>
    /// 服务内部的守护宿主：只用一套 RuleStore/SettingsStore/ProcessGuard 长期运行；
    /// 发现 rules.json / settings.json 变化时原地重新加载（不重建引擎，因此不会误杀已运行的进程），
    /// 并响应 UI 写入的「立即扫描」触发文件（对应「添加规则后立即结束正在运行的匹配进程」）。
    /// 同时每约 5 秒确认看门狗服务是否存活，若被结束则重新拉起（互为看门狗）。
    /// </summary>
    public sealed class GuardHost : IDisposable
    {
        private readonly string _rulesFile;
        private readonly string _settingsFile;
        private readonly string _triggerFile;
        private readonly string _appDir;
        private readonly LogService _log;
        private CancellationTokenSource? _cts;
        private Task? _task;
        private DateTime _rulesStamp = DateTime.MinValue;
        private DateTime _settingsStamp = DateTime.MinValue;
        private DateTime _triggerStamp = DateTime.MinValue;
        private int _watchdogCounter;

        public GuardHost(string rulesFile, string settingsFile, string appDir, LogService log)
        {
            _rulesFile = rulesFile;
            _settingsFile = settingsFile;
            _triggerFile = AppPaths.RescanTriggerFile;
            _appDir = appDir;
            _log = log;
        }

        public void Start()
        {
            if (_task != null && !_task.IsCompleted) return;
            _cts = new CancellationTokenSource();
            _task = Task.Run(() => LoopAsync(_cts.Token));
        }

        private static DateTime Stamp(string path)
        {
            try { return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : DateTime.MinValue; }
            catch { return DateTime.MinValue; }
        }

        private void EnsureWatchdog(AppSettings current)
        {
            if (!current.SelfProtectionEnabled || File.Exists(AppPaths.WatchdogHoldFile)) return;
            if (GuardServiceManager.QueryWatchdogState() == GuardServiceState.Stopped)
            {
                var res = GuardServiceManager.StartWatchdog();
                if (res.ok) _log.Write("服务", "检测到看门狗服务已停止，已重新启动（互为看门狗）。");
            }
        }

        private async Task LoopAsync(CancellationToken ct)
        {
            RuleStore? rules = null;
            SettingsStore? settings = null;
            ProcessGuard? guard = null;
            try
            {
                rules = new RuleStore(_rulesFile);
                settings = new SettingsStore(_settingsFile);
                guard = new ProcessGuard(rules, settings, _log, _appDir);
                guard.Start();
                _rulesStamp = Stamp(_rulesFile);
                _settingsStamp = Stamp(_settingsFile);
                _triggerStamp = Stamp(_triggerFile);

                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        DateTime rs = Stamp(_rulesFile);
                        if (rs != _rulesStamp)
                        {
                            _rulesStamp = rs;
                            int before = CountEnabled(rules);
                            rules.Reload();
                            int after = CountEnabled(rules);
                            if (before == 0 && after > 0 && guard != null)
                            {
                                // 无规则 → 有规则：先把当前进程建立为已见基线，避免误杀已运行进程
                                guard.MarkCurrentProcessesSeen();
                            }
                            guard?.Poke();
                            _log.Write("服务", "检测到规则变化，已重新加载规则（不重建引擎）。");
                        }
                        DateTime ss = Stamp(_settingsFile);
                        if (ss != _settingsStamp)
                        {
                            _settingsStamp = ss;
                            settings.Reload();
                            guard?.Poke();
                            _log.Write("服务", "检测到设置变化，已重新加载设置。");
                        }
                        DateTime ts = Stamp(_triggerFile);
                        if (ts != _triggerStamp && ts != DateTime.MinValue)
                        {
                            _triggerStamp = ts;
                            guard.RescanAll();
                            _log.Write("服务", "收到立即扫描请求，已重新扫描当前进程。");
                        }
                        if (++_watchdogCounter >= 8)
                        {
                            _watchdogCounter = 0;
                            EnsureWatchdog(settings.Current);
                        }
                    }
                    catch (Exception ex)
                    {
                        _log.Write("服务", "守护宿主处理配置变化时出错：" + ex.Message);
                    }
                    try { await Task.Delay(800, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                }
            }
            catch (Exception ex)
            {
                _log.Write("服务", "守护宿主异常退出：" + ex.Message);
            }
            finally
            {
                try { guard?.Dispose(); } catch { }
            }
        }

        public void Dispose()
        {
            try { _cts?.Cancel(); } catch { }
            try { _task?.Wait(3000); } catch { }
            _cts?.Dispose();
            _cts = null;
            _task = null;
        }

        private static int CountEnabled(RuleStore store)
        {
            return store.SnapshotAppRules().Count(r => r.Enabled) + store.SnapshotCertRules().Count(r => r.Enabled);
        }
    }
}
