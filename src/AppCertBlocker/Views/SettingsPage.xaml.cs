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
                SwitchStartup.IsChecked = st.StartWithWindows;
                SwitchPolicy.IsChecked = S.Srp.IsEnabled;
                SwitchTray.IsChecked = st.ShowTrayIcon;
                SwitchMinTray.IsChecked = st.MinimizeToTray;
                SwitchMinTray.IsEnabled = st.ShowTrayIcon;
                SwitchStartMin.IsChecked = st.StartMinimized;
                SwitchStartMin.IsEnabled = st.ShowTrayIcon;
                SwitchDark.IsChecked = !string.Equals(st.Theme, "Light", StringComparison.OrdinalIgnoreCase);
                PolicyStatusText.Text = S.Srp.IsEnabled
                    ? "当前状态：已启用。规则列表变化时会自动同步到系统策略；关闭时会还原启用前的注册表状态。"
                    : "当前状态：未启用。开启后会把已启用的路径规则与证书规则写入系统策略。";
                DataPathText.Text = "数据目录：" + AppPaths.Root;
                RepoLink.NavigateUri = new Uri(AppInfo.RepoUrl);
            }
            finally { _loading = false; }
        }

        private void Guard_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchGuard.IsChecked == true;
            S.Settings.Update(s => s.GuardEnabled = on);
            if (on) S.Guard.Start(); else S.Guard.Stop();
            S.Log.Write("设置", on ? "已开启守护引擎。" : "已关闭守护引擎。");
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

        private void Startup_Click(object sender, RoutedEventArgs e)
        {
            if (_loading) return;
            bool on = SwitchStartup.IsChecked == true;
            S.Settings.Update(s => s.StartWithWindows = on);
            S.Startup.Apply(on);
            S.Log.Write("设置", on ? "已开启随 Windows 启动。" : "已关闭随 Windows 启动。");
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
            try
            {
                var (addedApps, addedCerts, skipped) = S.Rules.ImportFrom(dlg.FileName);
                S.Log.Write("规则", $"导入规则：新增应用 {addedApps} 条、证书 {addedCerts} 条，跳过 {skipped} 条。");
                MessageBox.Show(Window.GetWindow(this),
                    $"导入完成：\n新增应用规则 {addedApps} 条\n新增证书规则 {addedCerts} 条\n跳过 {skipped} 条（重复、无效或受保护）",
                    "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
                if (S.Settings.Current.TerminateRunningOnAdd) S.Guard.RescanAll();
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
