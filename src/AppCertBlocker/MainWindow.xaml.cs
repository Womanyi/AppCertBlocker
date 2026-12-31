using System;
using System.ComponentModel;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using AppCertBlocker.Core;
using AppCertBlocker.Views;
using Drawing = System.Drawing;
using WinForms = System.Windows.Forms;

namespace AppCertBlocker
{
    public partial class MainWindow : Window
    {
        private static AppServices S => App.Services;
        private readonly Views.AppsPage _appsPage = new Views.AppsPage();
        private readonly Views.CertsPage _certsPage = new Views.CertsPage();
        private readonly Views.LogsPage _logsPage = new Views.LogsPage();
        private readonly Views.SettingsPage _settingsPage = new Views.SettingsPage();
        private readonly WinForms.NotifyIcon _tray;
        private readonly WinForms.ContextMenuStrip _trayMenu;
        private readonly WinForms.ToolStripMenuItem _toggleGuardItem;
        private readonly DispatcherTimer _statusTimer = new DispatcherTimer();
        private bool _exiting;
        private bool _ready;
        private bool _locked;

        /// <summary>以 --minimized 启动且设置了「显示托盘图标 + 启动时最小化到托盘」时，初始不显示主窗口。</summary>
        public bool StartHidden { get; }

        public MainWindow(bool minimizedArg, string? initialPage = null)
        {
            InitializeComponent();

            bool showTray = S.Settings.Current.ShowTrayIcon;
            StartHidden = minimizedArg && showTray && S.Settings.Current.StartMinimized;

            _tray = new WinForms.NotifyIcon
            {
                Text = "AppCertBlocker · 应用与证书黑名单",
                Icon = LoadAppIcon(),
                Visible = false
            };
            _trayMenu = new WinForms.ContextMenuStrip();
            _trayMenu.Items.Add("打开主界面", null, (_, __) => ShowFromTray());
            _toggleGuardItem = new WinForms.ToolStripMenuItem("暂停保护", null, (_, __) => ToggleGuardFromTray());
            _trayMenu.Items.Add(_toggleGuardItem);
            _trayMenu.Items.Add(new WinForms.ToolStripSeparator());
            _trayMenu.Items.Add("退出", null, (_, __) => ExitFromTray());
            _tray.ContextMenuStrip = _trayMenu;
            _tray.DoubleClick += (_, __) => ShowFromTray();

            S.Settings.Changed += OnExternalChange;
            S.Srp.StateChanged += OnExternalChange;

            StateChanged += (_, __) =>
            {
                if (WindowState == WindowState.Minimized)
                {
                    if (S.Settings.Current.PasswordProtectionEnabled && !_locked) LockNow();
                    if (S.Settings.Current.ShowTrayIcon && S.Settings.Current.MinimizeToTray)
                    {
                        Hide();
                        WindowState = WindowState.Normal;
                    }
                }
            };

            _statusTimer.Interval = TimeSpan.FromSeconds(3);
            _statusTimer.Tick += (_, __) => UpdateStatus();
            _statusTimer.Start();

            PageHost.Content = _appsPage;
            UpdateTray();
            UpdateStatus();
            _ready = true;
            if (!string.IsNullOrEmpty(initialPage)) Navigate(initialPage);
            if (S.Settings.Current.PasswordProtectionEnabled) LockNow(); else UnlockNow();
        }

        /// <summary>锁定配置界面（需要验证密码才能解锁）。</summary>
        public void LockNow()
        {
            if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(LockNow)); return; }
            _locked = true;
            LockErrorText.Visibility = Visibility.Collapsed;
            PasswordBox.Password = "";
            LockOverlay.Visibility = Visibility.Visible;
            Dispatcher.BeginInvoke(new Action(() => { try { PasswordBox.Focus(); } catch { } }), DispatcherPriority.Input);
            try { S.Log.Write("安全", "配置界面已锁定，需要验证密码解锁。"); } catch { }
        }

        private void UnlockNow()
        {
            _locked = false;
            LockOverlay.Visibility = Visibility.Collapsed;
            PasswordBox.Password = "";
            LockErrorText.Visibility = Visibility.Collapsed;
        }

        private void TryUnlock()
        {
            if (PasswordService.Verify(S.Settings.Current, PasswordBox.Password, DateTime.Today))
            {
                UnlockNow();
                try { S.Log.Write("安全", "密码验证通过，配置界面已解锁。"); } catch { }
                return;
            }
            LockErrorText.Text = "密码不正确，请重试。";
            LockErrorText.Visibility = Visibility.Visible;
            try { PasswordBox.SelectAll(); PasswordBox.Focus(); } catch { }
        }

        private void Unlock_Click(object sender, RoutedEventArgs e) => TryUnlock();

        private void PasswordBox_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                TryUnlock();
                e.Handled = true;
            }
        }

        private void LockExit_Click(object sender, RoutedEventArgs e) => ExitApplication();

        private static Drawing.Icon LoadAppIcon()
        {
            try
            {
                string exe = Compat.ExecutablePath();
                Drawing.Icon? icon = Drawing.Icon.ExtractAssociatedIcon(exe);
                if (icon != null) return icon;
            }
            catch { }
            return Drawing.SystemIcons.Shield;
        }

        private void Nav_Checked(object sender, RoutedEventArgs e)
        {
            if (!_ready) return;
            if (!(sender is RadioButton rb) || rb.Tag == null) return;
            Navigate(rb.Tag.ToString() ?? "");
        }

        private void Navigate(string tag)
        {
            RadioButton target = tag == "certs" ? NavCerts : tag == "logs" ? NavLogs : tag == "settings" ? NavSettings : NavApps;
            if (target.IsChecked != true) target.IsChecked = true;
            switch (tag)
            {
                case "certs":
                    PageHost.Content = _certsPage;
                    PageTitle.Text = "证书黑名单";
                    PageSubtitle.Text = "按代码签名证书拉黑，同一证书签名的程序都会被阻止。";
                    break;
                case "logs":
                    PageHost.Content = _logsPage;
                    PageTitle.Text = "运行日志";
                    PageSubtitle.Text = "查看后台守护服务的拦截记录、规则变更与系统策略操作。";
                    break;
                case "settings":
                    PageHost.Content = _settingsPage;
                    PageTitle.Text = "设置";
                    PageSubtitle.Text = "后台守护服务、系统策略层、界面与托盘、数据与关于。";
                    break;
                default:
                    PageHost.Content = _appsPage;
                    PageTitle.Text = "应用黑名单";
                    PageSubtitle.Text = "按路径、文件名、SHA256 哈希拉黑指定程序，阻止其运行。";
                    break;
            }
        }

        private void OnExternalChange()
        {
            if (Dispatcher.CheckAccess()) { ApplyExternalChange(); }
            else Dispatcher.BeginInvoke(new Action(ApplyExternalChange));
        }

        private void ApplyExternalChange()
        {
            ThemeManager.Apply(S.Settings.Current.Theme);
            UpdateTray();
            UpdateStatus();
        }

        private void UpdateTray()
        {
            bool show = S.Settings.Current.ShowTrayIcon;
            try { _tray.Visible = show; } catch { }
            bool protecting = GuardServiceManager.QueryState() == GuardServiceState.Running && S.Settings.Current.GuardEnabled;
            _toggleGuardItem.Text = protecting ? "暂停保护" : "恢复保护";
        }

        private void UpdateStatus()
        {
            GuardServiceState state = GuardServiceManager.QueryState();
            bool serviceRunning = state == GuardServiceState.Running;
            bool protecting = serviceRunning && S.Settings.Current.GuardEnabled;
            GuardDot.Fill = (Brush)FindResource(protecting ? "SuccessBrush" : "SubtleTextBrush");
            GuardChipText.Text = protecting ? "后台守护运行中"
                : serviceRunning ? "守护已暂停"
                : state == GuardServiceState.NotInstalled ? "守护服务未安装"
                : state == GuardServiceState.Stopped ? "守护服务已停止"
                : "守护服务" + GuardServiceManager.Describe(state);
            PolicyChipText.Text = S.Srp.IsEnabled ? "系统策略：已启用" : "系统策略：未启用";
            SideGuardText.Text = protecting ? "● 后台守护运行中" : "○ 后台守护未运行";
            SideGuardText.Foreground = (Brush)FindResource(protecting ? "SuccessBrush" : "SubtleTextBrush");
            SidePolicyText.Text = S.Srp.IsEnabled ? "系统策略：已启用" : "系统策略：未启用";
            try { _toggleGuardItem.Text = protecting ? "暂停保护" : "恢复保护"; } catch { }
        }

        public void ShowFromTray()
        {
            if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(ShowFromTray)); return; }
            // 每次打开/恢复界面都要重新输入密码（启用密码保护时）
            if (S.Settings.Current.PasswordProtectionEnabled && !_locked) LockNow();
            if (!IsVisible) Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
            // 置前一次，确保从托盘唤起的窗口位于其他窗口之上
            Topmost = true;
            Topmost = false;
            Focus();
        }

        private void ToggleGuardFromTray()
        {
            bool protecting = GuardServiceManager.QueryState() == GuardServiceState.Running && S.Settings.Current.GuardEnabled;
            if (protecting)
            {
                S.Settings.Update(s => s.GuardEnabled = false);
                S.Log.Write("设置", "已暂停守护引擎（后台服务保持运行）。");
                Dispatcher.BeginInvoke(new Action(UpdateStatus));
            }
            else
            {
                S.Settings.Update(s => s.GuardEnabled = true);
                Task.Run(() =>
                {
                    var res = GuardServiceManager.Start();
                    S.Log.Write("服务", res.message);
                    Dispatcher.BeginInvoke(new Action(UpdateStatus));
                });
                Dispatcher.BeginInvoke(new Action(UpdateStatus));
            }
        }

        private void ExitFromTray()
        {
            if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(ExitFromTray)); return; }
            ExitApplication();
        }

        private void ExitApplication()
        {
            if (_exiting) return;
            _exiting = true;
            _statusTimer.Stop();
            try { _tray.Visible = false; } catch { }
            // 后台守护服务继续运行；这里只退出配置界面
            Application.Current.Shutdown();
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            base.OnClosing(e);
            if (_exiting) return;
            var st = S.Settings.Current;
            if (st.ShowTrayIcon && st.MinimizeToTray)
            {
                e.Cancel = true;
                if (st.PasswordProtectionEnabled && !_locked) LockNow();
                Hide();
                return;
            }
            e.Cancel = true;
            ExitApplication();
        }

        protected override void OnClosed(EventArgs e)
        {
            _statusTimer.Stop();
            try { S.Settings.Changed -= OnExternalChange; S.Srp.StateChanged -= OnExternalChange; } catch { }
            try { _tray.Visible = false; _tray.Dispose(); _trayMenu.Dispose(); } catch { }
            base.OnClosed(e);
        }
    }
}
