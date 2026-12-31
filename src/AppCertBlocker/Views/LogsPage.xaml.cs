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
        private long _lastSignature = -1;
        private static AppServices S => App.Services;

        public LogsPage()
        {
            InitializeComponent();
            _timer.Interval = TimeSpan.FromSeconds(2);
            _timer.Tick += (_, __) => { if (IsVisible) Refresh(false); };
            Loaded += (_, __) => { _timer.Start(); Refresh(true); };
            Unloaded += (_, __) => _timer.Stop();
        }

        /// <summary>从磁盘日志读取（包含后台守护服务写入的拦截记录），最新的在最上面。</summary>
        private void Refresh(bool force)
        {
            long sig = S.Log.FileSignature();
            if (!force && sig == _lastSignature) return;
            _lastSignature = sig;
            List<LogEntry> entries = new List<LogEntry>(S.Log.ReadRecentFromFiles(500));
            LogList.ItemsSource = entries;
            EmptyPanel.Visibility = entries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            CountText.Text = $"最近 {entries.Count} 条";
        }

        private void Refresh_Click(object sender, RoutedEventArgs e) => Refresh(true);

        private void ExportLog_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "导出日志",
                Filter = "文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*",
                FileName = "AppCertBlocker-logs-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".txt"
            };
            if (dlg.ShowDialog(Window.GetWindow(this)) != true) return;
            try
            {
                var entries = S.Log.ReadRecentFromFiles(500);
                var sb = new System.Text.StringBuilder();
                foreach (var en in entries) sb.AppendLine(en.LineText);
                System.IO.File.WriteAllText(dlg.FileName, sb.ToString(), new System.Text.UTF8Encoding(false));
                S.Log.Write("系统", "已导出日志到：" + dlg.FileName);
                MessageBox.Show(Window.GetWindow(this), "日志已导出：\n" + dlg.FileName, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(Window.GetWindow(this), "导出日志失败：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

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
