using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using AppCertBlocker.Core;
using AppCertBlocker.Models;
using Microsoft.Win32;

namespace AppCertBlocker.Views
{
    public partial class AppsPage : UserControl
    {
        private List<AppRule> _all = new List<AppRule>();
        private bool _subscribed;
        private static AppServices S => App.Services;

        public AppsPage()
        {
            InitializeComponent();
            Loaded += OnLoaded;
            Unloaded += OnUnloaded;
            Reload();
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            if (!_subscribed)
            {
                S.Rules.Changed += OnRulesChanged;
                S.Srp.StateChanged += OnPolicyChanged;
                _subscribed = true;
            }
            Reload();
        }

        private void OnUnloaded(object sender, RoutedEventArgs e)
        {
            if (_subscribed)
            {
                S.Rules.Changed -= OnRulesChanged;
                S.Srp.StateChanged -= OnPolicyChanged;
                _subscribed = false;
            }
        }

        private void OnRulesChanged()
        {
            if (Dispatcher.CheckAccess()) Reload();
            else Dispatcher.BeginInvoke(new Action(Reload));
        }

        private void OnPolicyChanged()
        {
            if (Dispatcher.CheckAccess()) Reload();
            else Dispatcher.BeginInvoke(new Action(Reload));
        }

        private void Reload()
        {
            _all = S.Rules.SnapshotAppRules().OrderByDescending(r => r.CreatedAt).ToList();
            ApplyFilter();
            UpdateFooter();
        }

        private void ApplyFilter()
        {
            string q = SearchBox.Text?.Trim() ?? "";
            List<AppRule> view = _all.Where(r =>
                q.Length == 0 || r.DisplayName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                               || r.Value.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
            RuleList.ItemsSource = view;
            EmptyPanel.Visibility = view.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        private void UpdateFooter()
        {
            int path = _all.Count(r => r.Kind == RuleKind.Path);
            int guardOnly = _all.Count - path;
            string policy = S.Srp.IsEnabled ? "系统策略层：已启用（路径规则同步写入 SRP）" : "系统策略层：未启用（仅守护层生效）";
            FooterText.Text = $"共 {_all.Count} 条规则：路径 {path} 条，守护层专用 {guardOnly} 条。{policy}";
        }

        private void Search_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (SearchHint != null)
                SearchHint.Visibility = string.IsNullOrEmpty(SearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;
            ApplyFilter();
        }

        private async void Import_Click(object sender, RoutedEventArgs e)
        {
            await RulesTransfer.ImportAsync(Window.GetWindow(this));
        }

        private void Export_Click(object sender, RoutedEventArgs e)
        {
            RulesTransfer.Export(Window.GetWindow(this));
        }

        private async void Add_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "选择要拉黑的程序",
                Multiselect = true,
                Filter = "可执行文件 (*.exe;*.com;*.bat;*.cmd;*.msi;*.scr;*.ps1;*.vbs)|*.exe;*.com;*.bat;*.cmd;*.msi;*.scr;*.ps1;*.vbs|所有文件 (*.*)|*.*"
            };
            if (dlg.ShowDialog(Window.GetWindow(this)) != true) return;
            foreach (string file in dlg.FileNames)
                await AddProgramAsync(file);
        }

        private async void PickProcess_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new ProcessPickerWindow { Owner = Window.GetWindow(this) };
            if (dlg.ShowDialog() == true && !string.IsNullOrEmpty(dlg.SelectedPath))
                await AddProgramAsync(dlg.SelectedPath);
        }

        private async Task AddProgramAsync(string path)
        {
            ProgramInfo info;
            try { info = await Task.Run(() => ProgramProbe.Probe(path)); }
            catch (Exception ex)
            {
                MessageBox.Show(Window.GetWindow(this), "读取程序信息失败：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            if (info.IsProtected)
            {
                MessageBox.Show(Window.GetWindow(this), "为保护系统与软件自身，不能拉黑该程序：\n" + info.FilePath, "无法添加", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            var dlg = new AddAppDialog(info) { Owner = Window.GetWindow(this) };
            if (dlg.ShowDialog() != true) return;
            AddChoice choice = dlg.SelectedChoice;
            bool added;
            string desc;

            if (choice == AddChoice.Certificate)
            {
                added = await AddCertificateFromFileAsync(info.FilePath);
                return;
            }
            var rule = new AppRule
            {
                DisplayName = info.FileName,
                Publisher = info.SignerSubject,
                SourceFile = info.FilePath,
                Enabled = true,
                CreatedAt = DateTime.Now
            };
            switch (choice)
            {
                case AddChoice.FileName:
                    rule.Kind = RuleKind.FileName;
                    rule.Value = info.FileName;
                    desc = "文件名规则";
                    break;
                case AddChoice.Sha256:
                    rule.Kind = RuleKind.Sha256;
                    rule.Value = info.Sha256;
                    desc = "SHA256 哈希规则";
                    break;
                default:
                    rule.Kind = RuleKind.Path;
                    rule.Value = info.FilePath;
                    desc = "路径规则";
                    break;
            }
            if (choice == AddChoice.Sha256 && string.IsNullOrEmpty(info.Sha256))
            {
                MessageBox.Show(Window.GetWindow(this), "无法计算该文件的 SHA256（文件不可读或大小为 0）。", "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            added = S.Rules.AddAppRule(rule);
            if (!added)
            {
                MessageBox.Show(Window.GetWindow(this), "这条规则已经存在。", "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            S.Log.Write("规则", $"添加应用规则「{info.FileName}」（{desc}）：{rule.Value}");
            if (choice == AddChoice.Sha256 || choice == AddChoice.FileName)
                S.Log.Write("规则", "该规则仅由守护层执行，不写入系统策略。");
            await AfterRuleChangedAsync();
        }

        private async Task<bool> AddCertificateFromFileAsync(string filePath)
        {
            var cert = CertificateService.TryExtractSigner(filePath);
            if (cert == null)
            {
                MessageBox.Show(Window.GetWindow(this), "该文件没有可读取的签名者证书（可能未签名，或使用目录签名）。", "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
                return false;
            }
            try
            {
                var rule = CertificateService.ToRule(cert, filePath);
                if (S.Rules.SnapshotCertRules().Any(c => RuleMatcher.MatchThumbprint(c.Thumbprint, rule.Thumbprint)))
                {
                    MessageBox.Show(Window.GetWindow(this), "该发布者证书已经在证书黑名单中。", "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
                    return false;
                }
                bool addedToStore = CertificateService.AddToUntrustedStore(cert, out string err);
                if (err.Length > 0)
                    S.Log.Write("证书", "加入「不受信任的证书」存储失败：" + err);
                rule.AddedToUntrustedStore = addedToStore;
                if (S.Rules.AddCertRule(rule))
                {
                    S.Log.Write("证书", $"添加发布者证书规则「{rule.DisplayName}」（{rule.Subject}，指纹 {rule.Thumbprint}），同一证书签名的程序将被拉黑。");
                    await AfterRuleChangedAsync();
                    MessageBox.Show(Window.GetWindow(this), "已添加发布者证书规则，可在「证书黑名单」中查看。", "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
                    return true;
                }
                if (addedToStore) CertificateService.RemoveFromUntrustedStore(rule.Thumbprint, out _);
                return false;
            }
            finally { cert.Dispose(); }
        }

        private async Task AfterRuleChangedAsync()
        {
            if (S.Settings.Current.TerminateRunningOnAdd) GuardServiceManager.RequestRescan();
            await SyncPolicyAsync();
        }

        private async Task SyncPolicyAsync()
        {
            if (!S.Srp.IsEnabled) return;
            var result = await Task.Run(() => S.Srp.Sync());
            if (!result.ok)
                MessageBox.Show(Window.GetWindow(this), result.message, "系统策略同步", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        private async void Toggle_Click(object sender, RoutedEventArgs e)
        {
            if (!((sender as CheckBox)?.DataContext is AppRule r)) return;
            bool enable = (sender as CheckBox)?.IsChecked == true;
            if (!enable && !SecurityGate.ConfirmSensitive(Window.GetWindow(this), "停用应用规则「" + r.DisplayName + "」"))
            {
                Reload();
                return;
            }
            S.Rules.SetAppRuleEnabled(r.Id, enable);
            S.Log.Write("规则", $"{(enable ? "启用" : "停用")}应用规则「{r.DisplayName}」（{r.KindText}）。");
            if (enable && S.Settings.Current.TerminateRunningOnAdd) GuardServiceManager.RequestRescan();
            await SyncPolicyAsync();
        }

        private async void Delete_Click(object sender, RoutedEventArgs e)
        {
            if (!((sender as Button)?.DataContext is AppRule r)) return;
            var answer = MessageBox.Show(Window.GetWindow(this), $"确定删除这条规则吗？\n\n{r.DisplayName}\n{r.KindText}：{r.Value}", "删除规则",
                MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (answer != MessageBoxResult.Yes) return;
            if (!SecurityGate.ConfirmSensitive(Window.GetWindow(this), "删除应用规则「" + r.DisplayName + "」")) return;
            S.Rules.RemoveAppRule(r.Id);
            S.Log.Write("规则", $"删除应用规则「{r.DisplayName}」（{r.KindText}）。");
            await SyncPolicyAsync();
        }
    }
}
