using System;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using AppCertBlocker.Core;
using AppCertBlocker.Models;
using AppCertBlocker.Views;

namespace AppCertBlocker
{
    /// <summary>应用内共享的服务集合。</summary>
    public sealed class AppServices
    {
        public SettingsStore Settings = null!;
        public RuleStore Rules = null!;
        public LogService Log = null!;
        public ProcessGuard Guard = null!;
        public SrpPolicyManager Srp = null!;
        public StartupService Startup = null!;
        public string AppDir = "";
    }

    public partial class App : Application
    {
        public static AppServices Services { get; private set; } = null!;

        private SingleInstance? _single;
        private MainWindow? _main;

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);
            DispatcherUnhandledException += OnUnhandledException;

            try
            {
                AppPaths.EnsureCreated();
            }
            catch (Exception ex)
            {
                MessageBox.Show("无法创建数据目录：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Error);
                Shutdown(1);
                return;
            }

            Services = BuildServices();

            // 内部自检（开发/发布验证用）：依次构造并短暂显示各窗口，结果写入数据目录 ui-smoke.log
            if (e.Args.Any(a => string.Equals(a, "--ui-smoke", StringComparison.OrdinalIgnoreCase)))
            {
                RunUiSmoke();
                Shutdown(0);
                return;
            }

            // 卸载时由安装程序调用：解除系统策略、移除本软件写入的证书与自启项，然后退出
            if (e.Args.Any(a => string.Equals(a, "--cleanup-policy", StringComparison.OrdinalIgnoreCase)))
            {
                CleanupAll();
                Shutdown(0);
                return;
            }

            _single = new SingleInstance();
            if (!_single.TryAcquire(() => Dispatcher.BeginInvoke(new Action(() => _main?.ShowFromTray()))))
            {
                Shutdown(0);
                return;
            }

            ThemeManager.Apply(Services.Settings.Current.Theme);

            if (!Services.Settings.Current.AgreementAccepted)
            {
                var dlg = new AgreementWindow();
                if (dlg.ShowDialog() != true)
                {
                    Shutdown(0);
                    return;
                }
                Services.Settings.Update(s => s.AgreementAccepted = true);
                Services.Log.Write("系统", "用户已阅读并同意用户协议与免责声明。");
            }

            Services.Startup.Apply(Services.Settings.Current.StartWithWindows);

            bool minimizedArg = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));
            string? initialPage = null;
            foreach (string a in e.Args)
            {
                if (a.StartsWith("--page=", StringComparison.OrdinalIgnoreCase))
                    initialPage = a.Substring("--page=".Length);
            }
            _main = new MainWindow(minimizedArg, initialPage);
            MainWindow = _main;
            if (!_main.StartHidden) _main.Show();
            if (Services.Settings.Current.GuardEnabled) Services.Guard.Start();

            // 上次退出时若系统策略状态与设置不一致（例如异常退出），在后台自动纠正
            if (Services.Srp.IsEnabled || Services.Settings.Current.SystemPolicyEnabled)
            {
                bool wantOn = Services.Settings.Current.SystemPolicyEnabled;
                Task.Run(() =>
                {
                    try
                    {
                        if (wantOn) Services.Srp.Sync();
                        else Services.Srp.Disable();
                    }
                    catch { }
                });
            }
        }

        private static AppServices BuildServices()
        {
            string appDir = AppContext.BaseDirectory.TrimEnd('\\');
            var s = new AppServices { AppDir = appDir };
            s.Log = new LogService(AppPaths.LogsDir);
            s.Settings = new SettingsStore(AppPaths.SettingsFile);
            s.Rules = new RuleStore(AppPaths.RulesFile);
            s.Guard = new ProcessGuard(s.Rules, s.Settings, s.Log, appDir);
            s.Srp = new SrpPolicyManager(AppPaths.SrpStateFile, s.Rules, s.Log);
            s.Startup = new StartupService();
            return s;
        }

        private static void CleanupAll()
        {
            try { Services.Srp.CleanupAll(); } catch { }
            try
            {
                foreach (var c in Services.Rules.SnapshotCertRules().Where(c => c.AddedToUntrustedStore))
                    CertificateService.RemoveFromUntrustedStore(c.Thumbprint, out _);
            }
            catch { }
            try { Services.Startup.Remove(); } catch { }
        }

        private void RunUiSmoke()
        {
            var report = new System.Text.StringBuilder();
            string appExe = System.IO.Path.Combine(AppContext.BaseDirectory, "AppCertBlocker.exe");
            void Try(string name, Action action)
            {
                try { action(); report.AppendLine("[OK] " + name); }
                catch (Exception ex) { report.AppendLine("[FAIL] " + name + ": " + ex.ToString()); }
            }
            Try("AgreementWindow", () => { var w = new AgreementWindow(false); w.Show(); w.Close(); });
            Try("MainWindow(apps)", () => { var w = new MainWindow(false, "apps"); w.Show(); w.Close(); });
            Try("MainWindow(certs)", () => { var w = new MainWindow(false, "certs"); w.Show(); w.Close(); });
            Try("MainWindow(logs)", () => { var w = new MainWindow(false, "logs"); w.Show(); w.Close(); });
            Try("MainWindow(settings)", () => { var w = new MainWindow(false, "settings"); w.Show(); w.Close(); });
            Try("AddAppDialog", () =>
            {
                var info = ProgramProbe.Probe(appExe);
                var w = new AddAppDialog(info); w.Show(); w.Close();
            });
            Try("ProcessPickerWindow", () => { var w = new ProcessPickerWindow(); w.Show(); w.Close(); });
            try { System.IO.File.WriteAllText(System.IO.Path.Combine(AppPaths.Root, "ui-smoke.log"), report.ToString(), new System.Text.UTF8Encoding(false)); } catch { }
        }

        private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            try { Services?.Log?.Write("系统", "未处理异常：" + e.Exception.ToString()); } catch { }
            e.Handled = true;
            MessageBox.Show("发生未处理的错误：\n" + e.Exception.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        protected override void OnExit(ExitEventArgs e)
        {
            try { Services?.Guard?.Dispose(); } catch { }
            try { _single?.Dispose(); } catch { }
            base.OnExit(e);
        }
    }
}
