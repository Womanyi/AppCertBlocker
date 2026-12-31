using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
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
        private bool _exiting;
        private bool _ready;

        /// <summary>以 --minimized 启动且设置了「启动时最小化到托盘」时，初始不显示主窗口。</summary>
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
            S.Guard.StateChanged += OnExternalChange;
            S.Srp.StateChanged += OnExternalChange;

            StateChanged += (_, __) =>
            {
                if (WindowState == WindowState.Minimized && S.Settings.Current.ShowTrayIcon && S.Settings.Current.MinimizeToTray)
                {
                    Hide();
                    WindowState = WindowState.Normal;
                }
            };

            PageHost.Content = _appsPage;
            UpdateTray();
            UpdateStatus();
            _ready = true;
            if (!string.IsNullOrEmpty(initialPage)) Navigate(initialPage);
        }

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
                    PageSubtitle.Text = "查看守护层的拦截记录、规则变更与系统策略操作。";
                    break;
                case "settings":
                    PageHost.Content = _settingsPage;
                    PageTitle.Text = "设置";
                    PageSubtitle.Text = "运行保护、系统策略层、界面与托盘、数据与关于。";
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
            _toggleGuardItem.Text = S.Settings.Current.GuardEnabled ? "暂停保护" : "恢复保护";
        }

        private void UpdateStatus()
        {
            bool running = S.Guard.Running && S.Settings.Current.GuardEnabled;
            GuardDot.Fill = (Brush)FindResource(running ? "SuccessBrush" : "SubtleTextBrush");
            GuardChipText.Text = running ? "守护运行中" : "守护已停止";
            PolicyChipText.Text = S.Srp.IsEnabled ? "系统策略：已启用" : "系统策略：未启用";
            SideGuardText.Text = running ? "● 实时保护已开启" : "○ 实时保护已关闭";
            SideGuardText.Foreground = (Brush)FindResource(running ? "SuccessBrush" : "SubtleTextBrush");
            SidePolicyText.Text = S.Srp.IsEnabled ? "系统策略：已启用" : "系统策略：未启用";
        }

        public void ShowFromTray()
        {
            if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(ShowFromTray)); return; }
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
            bool turnOn = !S.Settings.Current.GuardEnabled;
            S.Settings.Update(s => s.GuardEnabled = turnOn);
            if (turnOn) S.Guard.Start(); else S.Guard.Stop();
            S.Log.Write("设置", turnOn ? "已从托盘恢复保护。" : "已从托盘暂停保护。");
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
            try { _tray.Visible = false; } catch { }
            try { S.Guard.Stop(); } catch { }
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
                Hide();
                return;
            }
            e.Cancel = true;
            ExitApplication();
        }

        protected override void OnClosed(EventArgs e)
        {
            try { S.Settings.Changed -= OnExternalChange; S.Guard.StateChanged -= OnExternalChange; S.Srp.StateChanged -= OnExternalChange; } catch { }
            try { _tray.Visible = false; _tray.Dispose(); _trayMenu.Dispose(); } catch { }
            base.OnClosed(e);
        }
    }
}
