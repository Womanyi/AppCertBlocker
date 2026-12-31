using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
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
        private long _lastVersion = -1;
        private static AppServices S => App.Services;

        public LogsPage()
        {
            InitializeComponent();
            _timer.Interval = TimeSpan.FromSeconds(1.2);
            _timer.Tick += (_, __) => { if (IsVisible && S.Log.Version != _lastVersion) Refresh(); };
            Loaded += (_, __) => { _timer.Start(); Refresh(); };
            Unloaded += (_, __) => _timer.Stop();
        }

        private void Refresh()
        {
            List<LogEntry> entries = S.Log.Snapshot().Reverse().ToList();
            _lastVersion = S.Log.Version;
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

        private void Clear_Click(object sender, RoutedEventArgs e)
        {
            S.Log.Clear();
            Refresh();
        }
    }
}
