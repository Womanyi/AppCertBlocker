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
    /// <summary>应用内共享的服务集合（界面进程一侧；后台守护在 Windows 服务进程内运行）。</summary>
    public sealed class AppServices
    {
        public SettingsStore Settings = null!;
        public RuleStore Rules = null!;
        public LogService Log = null!;
        public SrpPolicyManager Srp = null!;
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
            RemoveLegacyRunEntry(); // 迁移：v1.0.0 使用 HKLM Run 项自启，v1.0.1 起改为后台服务，清掉旧项

            // 内部自检（开发/发布验证用）：依次构造并短暂显示各窗口，结果写入数据目录 ui-smoke.log
            if (HasArg(e.Args, "--ui-smoke"))
            {
                RunUiSmoke();
                Shutdown(0);
                return;
            }

            // 服务管理命令行（安装程序 / 卸载程序 / 自动化使用）
            if (HasArg(e.Args, "--install-service"))
            {
                var res = GuardServiceManager.InstallOrUpdateAndStart();
                Services.Log.Write("服务", res.message);
                Shutdown(res.ok ? 0 : 1);
                return;
            }
            if (HasArg(e.Args, "--remove-service"))
            {
                var res = GuardServiceManager.Remove();
                Services.Log.Write("服务", res.message);
                Shutdown(res.ok ? 0 : 1);
                return;
            }
            if (HasArg(e.Args, "--start-service"))
            {
                var res = GuardServiceManager.Start();
                Services.Log.Write("服务", res.message);
                Shutdown(res.ok ? 0 : 1);
                return;
            }
            if (HasArg(e.Args, "--stop-service"))
            {
                var res = GuardServiceManager.Stop();
                Services.Log.Write("服务", res.message);
                Shutdown(res.ok ? 0 : 1);
                return;
            }

            // 卸载时由安装程序调用：解除系统策略、移除本软件写入的证书、移除守护服务，然后退出
            if (HasArg(e.Args, "--cleanup-policy"))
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

            // 首次使用：引导安装后台守护服务（开机自启；界面可随时关闭，服务继续工作，不显示托盘图标）
            if (GuardServiceManager.QueryState() == GuardServiceState.NotInstalled)
            {
                var answer = MessageBox.Show(
                    "AppCertBlocker 的守护引擎以 Windows 后台服务方式运行：\n" +
                    "· 开机自动启动，无需登录界面，也不显示托盘图标；\n" +
                    "· 关闭本界面后守护继续在后台工作；\n" +
                    "· 服务指向当前程序位置，移动本程序后需要重新安装服务。\n\n" +
                    "是否立即安装并启动后台守护服务？（也可以稍后在 设置 → 后台守护服务 中安装）",
                    "安装后台守护服务", MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (answer == MessageBoxResult.Yes)
                {
                    var res = GuardServiceManager.InstallOrUpdateAndStart();
                    Services.Log.Write("服务", res.message);
                    if (!res.ok)
                        MessageBox.Show("安装守护服务失败：\n" + res.message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }

            bool minimizedArg = HasArg(e.Args, "--minimized");
            string? initialPage = null;
            foreach (string a in e.Args)
            {
                if (a.StartsWith("--page=", StringComparison.OrdinalIgnoreCase))
                    initialPage = a.Substring("--page=".Length);
            }
            _main = new MainWindow(minimizedArg, initialPage);
            MainWindow = _main;
            if (!_main.StartHidden) _main.Show();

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

        private static bool HasArg(string[] args, string name)
            => args.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));

        private static AppServices BuildServices()
        {
            string appDir = AppContext.BaseDirectory.TrimEnd('\\');
            var s = new AppServices { AppDir = appDir };
            s.Log = new LogService(AppPaths.LogsDir);
            s.Settings = new SettingsStore(AppPaths.SettingsFile);
            s.Rules = new RuleStore(AppPaths.RulesFile);
            s.Srp = new SrpPolicyManager(AppPaths.SrpStateFile, s.Rules, s.Log);
            return s;
        }

        private static void CleanupAll()
        {
            RemoveLegacyRunEntry();
            try { Services.Srp.CleanupAll(); } catch { }
            try
            {
                foreach (var c in Services.Rules.SnapshotCertRules().Where(c => c.AddedToUntrustedStore))
                    CertificateService.RemoveFromUntrustedStore(c.Thumbprint, out _);
            }
            catch { }
            try { var res = GuardServiceManager.Remove(); Services.Log.Write("服务", res.message); } catch { }
        }

        /// <summary>移除 v1.0.0 遗留的 HKLM\\...\\Run 自启项（v1.0.1 起改用后台守护服务）。</summary>
        private static void RemoveLegacyRunEntry()
        {
            try
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true);
                if (key != null && key.GetValue("AppCertBlocker") != null) key.DeleteValue("AppCertBlocker", false);
            }
            catch { }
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
            Try("PasswordPromptWindow", () => { var w = new PasswordPromptWindow("测试操作"); w.Show(); w.Close(); });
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
            try { _single?.Dispose(); } catch { }
            base.OnExit(e);
        }
    }
}
