using System;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using AppCertBlocker.Models;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// Windows 服务宿主：以 LocalSystem 身份在后台运行守护引擎，不需要用户登录界面或托盘图标。
    /// 由 SCM 以 "AppCertBlocker.exe --service" 启动。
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
                _log = new LogService(AppPaths.LogsDir);
                _host = new GuardHost(AppPaths.RulesFile, AppPaths.SettingsFile, AppContext.BaseDirectory.TrimEnd('\\'), _log);
                _host.Start();
                _log.Write("服务", "守护服务已启动：后台轮询守护引擎开始工作。");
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
    /// 服务内部的守护宿主：只用一套 RuleStore/SettingsStore/ProcessGuard 长期运行；
    /// 发现 rules.json / settings.json 变化时原地重新加载（不重建引擎，因此不会误杀已运行的进程），
    /// 并响应 UI 写入的「立即扫描」触发文件（对应「添加规则后立即结束正在运行的匹配进程」）。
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
                            rules.Reload();
                            _log.Write("服务", "检测到规则变化，已重新加载规则（不重建引擎）。");
                        }
                        DateTime ss = Stamp(_settingsFile);
                        if (ss != _settingsStamp)
                        {
                            _settingsStamp = ss;
                            settings.Reload();
                            _log.Write("服务", "检测到设置变化，已重新加载设置。");
                        }
                        DateTime ts = Stamp(_triggerFile);
                        if (ts != _triggerStamp && ts != DateTime.MinValue)
                        {
                            _triggerStamp = ts;
                            guard.RescanAll();
                            _log.Write("服务", "收到立即扫描请求，已重新扫描当前进程。");
                        }
                    }
                    catch (Exception ex)
                    {
                        _log.Write("服务", "守护宿主处理配置变化时出错：" + ex.Message);
                    }
                    try { await Task.Delay(400, ct).ConfigureAwait(false); }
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
    }
}
