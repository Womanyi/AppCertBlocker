using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using AppCertBlocker.Core;
using AppCertBlocker.Models;

namespace AppCertBlocker.Views
{
    public partial class ProcessPickerWindow : Window
    {
        private List<ProcessInfoRow> _all = new List<ProcessInfoRow>();
        public string SelectedPath { get; private set; } = "";

        public ProcessPickerWindow()
        {
            InitializeComponent();
            Loaded += (_, __) => LoadProcesses();
        }

        private void LoadProcesses()
        {
            var list = new List<ProcessInfoRow>();
            var selfPid = System.Diagnostics.Process.GetCurrentProcess().Id;
            foreach (var p in NativeMethods.EnumerateProcesses())
            {
                if (p.Pid == selfPid) continue;
                string name = System.IO.Path.GetFileName(p.Path);
                if (ProtectedProcesses.IsProtectedProcessName(name)) continue;
                if (ProtectedProcesses.IsShieldedProcessPath(p.Path, AppContext.BaseDirectory)) continue;
                list.Add(new ProcessInfoRow { Pid = p.Pid, Name = name, Path = p.Path });
            }
            _all = list.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Pid).ToList();
            ApplyFilter();
        }

        private void ApplyFilter()
        {
            string q = SearchBox.Text?.Trim() ?? "";
            var view = _all.Where(r => q.Length == 0
                || r.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                || r.Path.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
            ProcList.ItemsSource = view;
            CountText.Text = $"共 {view.Count} 个进程";
            if (view.Count > 0 && ProcList.SelectedItem == null) ProcList.SelectedItem = view[0];
        }

        private void Search_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

        private void ProcList_MouseDoubleClick(object sender, MouseButtonEventArgs e) => ConfirmSelection();

        private void Select_Click(object sender, RoutedEventArgs e) => ConfirmSelection();

        private void ConfirmSelection()
        {
            if (ProcList.SelectedItem is ProcessInfoRow row && !string.IsNullOrEmpty(row.Path))
            {
                SelectedPath = row.Path;
                DialogResult = true;
            }
        }
    }
}
