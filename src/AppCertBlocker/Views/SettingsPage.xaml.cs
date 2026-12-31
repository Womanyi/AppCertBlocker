using System;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Navigation;
using AppCertBlocker.Core;
using Microsoft.Win32;

namespace AppCertBlocker.Views
{
    public partial class SettingsPage : UserControl
    {
        private bool _loading;
        private static AppServices S => App.Services;

        public SettingsPage()
        {
            InitializeComponent();
            Loaded += OnLoaded;
            Unloaded += OnUnloaded;
            LoadState();
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            S.Settings.Changed += OnExternalChange;
            S.Srp.StateChanged += OnExternalChange;
            LoadState();
        }

        private void OnUnloaded(object sender, RoutedEventArgs e)
        {
            S.Settings.Changed -= OnExternalChange;
            S.Srp.StateChanged -= OnExternalChange;
        }

        private void OnExternalChange()
        {
            if (Dispatcher.CheckAccess()) LoadState();
            else Dispatcher.BeginInvoke(new Action(LoadState));
        }

        private void LoadState()
        {
            _loading = true;
            try
            {
                var st = S.Settings.Current;
                SwitchGuard.IsChecked = st.GuardEnabled;
                SwitchKill.IsChecked = st.KillOnDetect;
                SwitchTerminate.IsChecked = st.TerminateRunningOnAdd;
                SwitchPolicy.IsChecked = S.Srp.IsEnabled;
                SwitchTray.IsChecked = st.ShowTrayIcon;
                SwitchMinTray.IsChecked = st.MinimizeToTray;
                SwitchMinTray.IsEnabled = st.ShowTrayIcon;
                SwitchStartMin.IsChecked = st.StartMinimized;
                SwitchStartMin.IsEnabled = st.ShowTrayIcon;
                SwitchDark.IsChecked = !string.Equals(st.Theme, "Light", StringComparison.OrdinalIgnoreCase);
                SwitchPassword.IsChecked = st.PasswordProtectionEnabled;
                PasswordStatusText.Text = PasswordService.HasCustomPassword(st)
                    ? "当前：已设置自定义密码（加盐哈希保存在本机，不保存明文）"
                    : "当前：未设置自定义密码";
                PolicyStatusText.Text = S.Srp.IsEnabled
                    ? "当前状态：已启用。规则列表变化时会自动同步到系统策略；关闭时会还原启用前的注册表状态。"
                    : "当前状态：未启用。开启后会把已启用的路径规则与证书规则写入系统策略。";
                DataPathText.Text = "数据目录：" + AppPaths.Root;
                RepoLink.NavigateUri = new Uri(AppInfo.RepoUrl);
                GuardServiceState svc = GuardServiceManager.QueryState();
                string svcText = GuardServiceManager.Describe(svc) + "（服务名 " + GuardServiceManager.ServiceName + "，开机自启）";
                if (svc == GuardServiceState.Running && !st.GuardEnabled) svcText = "运行中，但守护引擎开关为关闭，当前不扫描";
                if (svc == GuardServiceState.NotInstalled) svcText = "未安装。点击「安装并启动服务」后，守护将在后台以 Windows 服务运行并开机自启";
                ServiceStatusText.Text = svcText;
            }
            finally { _loading = false; }
        }

        private void Guard_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchGuard.IsChecked == true;
            if (!on && !SecurityGate.ConfirmSensitive(Window.GetWindow(this), "关闭守护引擎"))
            {
                LoadState();
                return;
            }
            S.Settings.Update(s => s.GuardEnabled = on);
            S.Log.Write("设置", on ? "已开启守护引擎（后台服务会在大约 1 秒内应用）。" : "已关闭守护引擎（后台服务保持运行，但不再扫描进程）。");
        }

        private void Kill_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchKill.IsChecked == true;
            S.Settings.Update(s => s.KillOnDetect = on);
            S.Log.Write("设置", on ? "检测到被拉黑进程时：立即结束。" : "检测到被拉黑进程时：仅记录日志。");
        }

        private void Terminate_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchTerminate.IsChecked == true;
            S.Settings.Update(s => s.TerminateRunningOnAdd = on);
            S.Log.Write("设置", on ? "添加规则后会立即结束正在运行的匹配进程。" : "添加规则后不会结束已运行的匹配进程。");
        }

        private async void ServiceInstall_Click(object sender, RoutedEventArgs e)
        {
            var confirm = MessageBox.Show(Window.GetWindow(this),
                "将安装（或更新）并启动后台守护服务：\n\n" +
                "服务名：" + GuardServiceManager.ServiceName + "\n" +
                "启动方式：开机自动启动（LocalSystem）\n" +
                "程序路径：" + Compat.ExecutablePath() + " --service\n\n" +
                "确定继续吗？",
                "安装并启动后台守护服务", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes) { LoadState(); return; }
            var res = await Task.Run(() => GuardServiceManager.InstallOrUpdateAndStart());
            S.Log.Write("服务", res.message);
            if (!res.ok) MessageBox.Show(Window.GetWindow(this), res.message, "后台守护服务", MessageBoxButton.OK, MessageBoxImage.Warning);
            LoadState();
        }

        private async void ServiceStart_Click(object sender, RoutedEventArgs e)
        {
            var res = await Task.Run(() => GuardServiceManager.Start());
            S.Log.Write("服务", res.message);
            if (!res.ok) MessageBox.Show(Window.GetWindow(this), res.message, "后台守护服务", MessageBoxButton.OK, MessageBoxImage.Warning);
            LoadState();
        }

        private async void ServiceStop_Click(object sender, RoutedEventArgs e)
        {
            if (!SecurityGate.ConfirmSensitive(Window.GetWindow(this), "停止后台守护服务")) { LoadState(); return; }
            var res = await Task.Run(() => GuardServiceManager.Stop());
            S.Log.Write("服务", res.message);
            if (!res.ok) MessageBox.Show(Window.GetWindow(this), res.message, "后台守护服务", MessageBoxButton.OK, MessageBoxImage.Warning);
            LoadState();
        }

        private async void ServiceRemove_Click(object sender, RoutedEventArgs e)
        {
            var confirm = MessageBox.Show(Window.GetWindow(this),
                "将停止并卸载后台守护服务 AppCertBlockerSvc。\n\n卸载后本软件不再进行后台实时拦截（系统策略层若已启用仍由 Windows 执行）。\n\n确定卸载服务吗？",
                "卸载后台守护服务", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes) { LoadState(); return; }
            if (!SecurityGate.ConfirmSensitive(Window.GetWindow(this), "卸载后台守护服务")) { LoadState(); return; }
            var res = await Task.Run(() => GuardServiceManager.Remove());
            S.Log.Write("服务", res.message);
            if (!res.ok) MessageBox.Show(Window.GetWindow(this), res.message, "后台守护服务", MessageBoxButton.OK, MessageBoxImage.Warning);
            LoadState();
        }

        private async void Policy_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool want = SwitchPolicy.IsChecked == true;
            if (want)
            {
                if (S.Srp.IsEnabled) return;
                var confirm = MessageBox.Show(Window.GetWindow(this),
                    "启用系统策略层会修改本机「软件限制策略」注册表，并把当前启用的路径规则与证书规则写入系统策略。\n\n首次启用前会备份原始策略状态，关闭时会还原。此操作会执行 gpupdate，可能需要等待数秒。\n\n确定启用吗？",
                    "启用系统策略层", MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (confirm != MessageBoxResult.Yes) { LoadState(); return; }
                S.Settings.Update(s => s.SystemPolicyEnabled = true);
                var result = await Task.Run(() => S.Srp.Sync());
                if (!result.ok)
                {
                    if (!S.Srp.IsEnabled) S.Settings.Update(s => s.SystemPolicyEnabled = false);
                    MessageBox.Show(Window.GetWindow(this), result.message, "系统策略层", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
            else
            {
                if (!S.Srp.IsEnabled) { LoadState(); return; }
                var confirm = MessageBox.Show(Window.GetWindow(this),
                    "确定解除系统策略层并恢复启用前的策略状态吗？\n\n之后只有守护层继续生效。",
                    "解除系统策略层", MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (confirm != MessageBoxResult.Yes) { LoadState(); return; }
                if (!SecurityGate.ConfirmSensitive(Window.GetWindow(this), "解除系统策略层")) { LoadState(); return; }
                S.Settings.Update(s => s.SystemPolicyEnabled = false);
                var result = await Task.Run(() => S.Srp.Disable());
                if (!result.ok)
                    MessageBox.Show(Window.GetWindow(this), result.message, "系统策略层", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            LoadState();
        }

        private void Tray_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchTray.IsChecked == true;
            S.Settings.Update(s => s.ShowTrayIcon = on);
            S.Log.Write("设置", on ? "已显示托盘图标。" : "已隐藏托盘图标（关闭窗口将退出程序）。");
        }

        private void MinTray_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchMinTray.IsChecked == true;
            S.Settings.Update(s => s.MinimizeToTray = on);
            S.Log.Write("设置", on ? "关闭主窗口时将最小化到托盘。" : "关闭主窗口时将退出程序。");
        }

        private void StartMin_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchStartMin.IsChecked == true;
            S.Settings.Update(s => s.StartMinimized = on);
            S.Log.Write("设置", on ? "启动时最小化到托盘。" : "启动时显示主窗口。");
        }

        private void Password_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchPassword.IsChecked == true;
            if (!on && !SecurityGate.ConfirmSensitive(Window.GetWindow(this), "关闭密码保护"))
            {
                LoadState();
                return;
            }
            S.Settings.Update(s => s.PasswordProtectionEnabled = on);
            S.Log.Write("安全", on ? "已开启密码保护：打开界面与部分敏感操作需要验证密码。" : "已关闭密码保护。");
            if (on && Window.GetWindow(this) is MainWindow mwOn) mwOn.LockNow();
        }

        private void LockNow_Click(object sender, RoutedEventArgs e)
        {
            if (Window.GetWindow(this) is MainWindow mw) mw.LockNow();
        }

        private void SavePassword_Click(object sender, RoutedEventArgs e)
        {
            string pwd = NewPasswordBox.Password;
            string confirm = ConfirmPasswordBox.Password;
            if (pwd.Length < 4)
            {
                MessageBox.Show(Window.GetWindow(this), "自定义密码至少需要 4 个字符。", "自定义密码", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            if (!string.Equals(pwd, confirm, StringComparison.Ordinal))
            {
                MessageBox.Show(Window.GetWindow(this), "两次输入的密码不一致。", "自定义密码", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            var current = S.Settings.Current;
            if (current.PasswordProtectionEnabled && PasswordService.HasCustomPassword(current)
                && !SecurityGate.ConfirmSensitive(Window.GetWindow(this), "修改自定义密码"))
                return;
            S.Settings.Update(s =>
            {
                PasswordService.SetCustomPassword(s, pwd);
                s.PasswordProtectionEnabled = true;
            });
            NewPasswordBox.Password = "";
            ConfirmPasswordBox.Password = "";
            S.Log.Write("安全", "已保存自定义密码并启用密码保护（密码以加盐哈希保存，不存明文）。");
            LoadState();
            MessageBox.Show(Window.GetWindow(this), "自定义密码已保存，密码保护已启用。", "自定义密码", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        private void ClearPassword_Click(object sender, RoutedEventArgs e)
        {
            var current = S.Settings.Current;
            if (!PasswordService.HasCustomPassword(current))
            {
                MessageBox.Show(Window.GetWindow(this), "当前没有设置自定义密码。", "自定义密码", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            var answer = MessageBox.Show(Window.GetWindow(this), "确定清除自定义密码吗？", "清除自定义密码", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (answer != MessageBoxResult.Yes) return;
            if (current.PasswordProtectionEnabled && !SecurityGate.ConfirmSensitive(Window.GetWindow(this), "清除自定义密码"))
                return;
            S.Settings.Update(s => PasswordService.ClearCustomPassword(s));
            S.Log.Write("安全", "已清除自定义密码。");
            LoadState();
        }

        private void Theme_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool dark = SwitchDark.IsChecked == true;
            S.Settings.Update(s => s.Theme = dark ? "Dark" : "Light");
            ThemeManager.Apply(dark ? "Dark" : "Light");
            S.Log.Write("设置", dark ? "已切换为深色主题。" : "已切换为浅色主题。");
        }

        private void OpenData_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                System.IO.Directory.CreateDirectory(AppPaths.Root);
                Process.Start(new ProcessStartInfo("explorer.exe", Compat.QuoteArg(AppPaths.Root)) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(Window.GetWindow(this), "无法打开数据目录：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void Export_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new SaveFileDialog { Title = "导出规则", Filter = "规则文件 (*.json)|*.json", FileName = "AppCertBlocker-rules.json" };
            if (dlg.ShowDialog(Window.GetWindow(this)) != true) return;
            try
            {
                S.Rules.ExportTo(dlg.FileName);
                S.Log.Write("规则", "已导出规则到：" + dlg.FileName);
                MessageBox.Show(Window.GetWindow(this), "规则已导出：\n" + dlg.FileName, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(Window.GetWindow(this), "导出失败：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private async void Import_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog { Title = "导入规则", Filter = "规则文件 (*.json)|*.json|所有文件 (*.*)|*.*" };
            if (dlg.ShowDialog(Window.GetWindow(this)) != true) return;
            if (!SecurityGate.ConfirmSensitive(Window.GetWindow(this), "导入规则")) return;
            try
            {
                var (addedApps, addedCerts, skipped) = S.Rules.ImportFrom(dlg.FileName);
                S.Log.Write("规则", $"导入规则：新增应用 {addedApps} 条、证书 {addedCerts} 条，跳过 {skipped} 条。");
                MessageBox.Show(Window.GetWindow(this),
                    $"导入完成：\n新增应用规则 {addedApps} 条\n新增证书规则 {addedCerts} 条\n跳过 {skipped} 条（重复、无效或受保护）",
                    "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
                if (S.Settings.Current.TerminateRunningOnAdd) GuardServiceManager.RequestRescan();
                if (S.Srp.IsEnabled)
                {
                    var result = await Task.Run(() => S.Srp.Sync());
                    if (!result.ok) MessageBox.Show(Window.GetWindow(this), result.message, "系统策略同步", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(Window.GetWindow(this), "导入失败：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void Agreement_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new AgreementWindow(false) { Owner = Window.GetWindow(this) };
            dlg.ShowDialog();
        }

        private void RepoLink_RequestNavigate(object sender, RequestNavigateEventArgs e)
        {
            try { Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true }); }
            catch { }
            e.Handled = true;
        }
    }
}
