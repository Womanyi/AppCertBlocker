using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using AppCertBlocker.Core;
using AppCertBlocker.Models;

namespace AppCertBlocker.Views
{
    public partial class LogsPage : UserControl
    {
        private readonly DispatcherTimer _timer = new DispatcherTimer();
        private static AppServices S => App.Services;

        public LogsPage()
        {
            InitializeComponent();
            _timer.Interval = TimeSpan.FromSeconds(1.5);
            _timer.Tick += (_, __) => { if (IsVisible) Refresh(); };
            Loaded += (_, __) => { _timer.Start(); Refresh(); };
            Unloaded += (_, __) => _timer.Stop();
        }

        /// <summary>从磁盘日志读取（包含后台守护服务写入的拦截记录），最新的在最上面。</summary>
        private void Refresh()
        {
            List<LogEntry> entries = new List<LogEntry>(S.Log.ReadRecentFromFiles(500));
            LogList.ItemsSource = entries;
            EmptyPanel.Visibility = entries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            CountText.Text = $"最近 {entries.Count} 条";
        }

        private void Refresh_Click(object sender, RoutedEventArgs e) => Refresh();

        private void OpenFolder_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                System.IO.Directory.CreateDirectory(AppPaths.LogsDir);
                Process.Start(new ProcessStartInfo("explorer.exe", Compat.QuoteArg(AppPaths.LogsDir)) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(Window.GetWindow(this), "无法打开日志目录：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
    }
}
