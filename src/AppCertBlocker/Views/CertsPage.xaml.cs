using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using AppCertBlocker.Core;
using AppCertBlocker.Models;
using Microsoft.Win32;

namespace AppCertBlocker.Views
{
    /// <summary>证书列表的显示行（含徽标的可见性）。</summary>
    public sealed class CertRow
    {
        public CertRule Rule { get; set; } = null!;
        public string Subject => Rule.Subject;
        public string Issuer => "颁发者：" + Rule.Issuer;
        public string SubjectTip => Rule.Subject + "\n序列号：" + Rule.SerialNumber + "\n有效期：" + Rule.NotBefore.ToString("yyyy-MM-dd") + " ~ " + Rule.NotAfter.ToString("yyyy-MM-dd");
        public string ThumbShort => Rule.Thumbprint.Length > 16 ? Rule.Thumbprint.Substring(0, 16) + "…" : Rule.Thumbprint;
        public string ThumbTip => "SHA1：" + Rule.Thumbprint + "\nSHA256：" + Rule.Sha256;
        public string ExpiryText => Rule.NotAfter.ToString("yyyy-MM-dd");
        public bool Enabled => Rule.Enabled;
        public Visibility UntrustedVis { get; set; }
        public Visibility PolicyVis { get; set; }
        public Visibility InactiveVis => (UntrustedVis == Visibility.Visible || PolicyVis == Visibility.Visible) ? Visibility.Collapsed : Visibility.Visible;
    }

    public partial class CertsPage : UserControl
    {
        private bool _subscribed;
        private static AppServices S => App.Services;

        public CertsPage()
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
                S.Rules.Changed += OnChanged;
                S.Srp.StateChanged += OnChanged;
                _subscribed = true;
            }
            Reload();
        }

        private void OnUnloaded(object sender, RoutedEventArgs e)
        {
            if (_subscribed)
            {
                S.Rules.Changed -= OnChanged;
                S.Srp.StateChanged -= OnChanged;
                _subscribed = false;
            }
        }

        private void OnChanged()
        {
            if (Dispatcher.CheckAccess()) Reload();
            else Dispatcher.BeginInvoke(new Action(Reload));
        }

        private void Reload()
        {
            var rules = S.Rules.SnapshotCertRules().OrderByDescending(r => r.CreatedAt).ToList();
            bool srpOn = S.Srp.IsEnabled;
            var rows = new List<CertRow>(rules.Count);
            foreach (var r in rules)
            {
                bool inStore = CertificateService.IsInUntrustedStore(r.Thumbprint);
                rows.Add(new CertRow
                {
                    Rule = r,
                    UntrustedVis = inStore ? Visibility.Visible : Visibility.Collapsed,
                    PolicyVis = (srpOn && r.Enabled && CertificateService.IsInPolicyStore(r.Thumbprint)) ? Visibility.Visible : Visibility.Collapsed
                });
            }
            CertList.ItemsSource = rows;
            EmptyPanel.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            CountText.Text = $"共 {rows.Count} 条证书规则";
        }

        private void ImportCert_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "选择证书或可执行文件",
                Filter = "证书或可执行文件 (*.cer;*.crt;*.pem;*.der;*.pfx;*.p12;*.exe;*.dll;*.msi;*.sys;*.scr)|*.cer;*.crt;*.pem;*.der;*.pfx;*.p12;*.exe;*.dll;*.msi;*.sys;*.scr|证书文件 (*.cer;*.crt;*.pem;*.der;*.pfx;*.p12)|*.cer;*.crt;*.pem;*.der;*.pfx;*.p12|可执行文件 (*.exe;*.dll;*.msi;*.sys;*.scr)|*.exe;*.dll;*.msi;*.sys;*.scr|所有文件 (*.*)|*.*"
            };
            if (dlg.ShowDialog(Window.GetWindow(this)) != true) return;
            if (CertificateService.IsExecutableFile(dlg.FileName))
            {
                X509Certificate2? extracted = CertificateService.TryExtractSigner(dlg.FileName);
                if (extracted == null)
                {
                    MessageBox.Show(Window.GetWindow(this), "无法从该可执行文件提取签名者证书（可能未签名，或使用目录签名）。", "导入证书", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
                try { AddCertificate(extracted, dlg.FileName, System.IO.Path.GetFileName(dlg.FileName)); }
                finally { extracted.Dispose(); }
                return;
            }
            try
            {
                X509Certificate2 cert = CertificateService.LoadCertificate(dlg.FileName);
                try { AddCertificate(cert, null, null); }
                finally { cert.Dispose(); }
            }
            catch (Exception ex)
            {
                MessageBox.Show(Window.GetWindow(this), "无法读取该证书文件（可能格式不受支持或 PFX 受密码保护）：\n" + ex.Message, "导入证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private async void ImportRules_Click(object sender, RoutedEventArgs e)
        {
            await RulesTransfer.ImportAsync(Window.GetWindow(this));
        }

        private void ExportRules_Click(object sender, RoutedEventArgs e)
        {
            RulesTransfer.Export(Window.GetWindow(this));
        }

        private void ExtractCert_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "选择已签名的程序以提取签名者证书",
                Filter = "可执行文件 (*.exe;*.dll;*.msi;*.sys;*.scr;*.com;*.ps1;*.cab)|*.exe;*.dll;*.msi;*.sys;*.scr;*.com;*.ps1;*.cab|所有文件 (*.*)|*.*"
            };
            if (dlg.ShowDialog(Window.GetWindow(this)) != true) return;
            X509Certificate2? cert = CertificateService.TryExtractSigner(dlg.FileName);
            if (cert == null)
            {
                MessageBox.Show(Window.GetWindow(this), "无法从该文件提取签名者证书（可能未签名，或使用目录签名）。", "提取证书", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            try { AddCertificate(cert, dlg.FileName, System.IO.Path.GetFileName(dlg.FileName)); }
            finally { cert.Dispose(); }
        }

        private async void AddCertificate(X509Certificate2 cert, string? sourceFile, string? displayName)
        {
            string thumb = RuleMatcher.CleanHex(cert.Thumbprint).ToUpperInvariant();
            if (S.Rules.SnapshotCertRules().Any(c => RuleMatcher.MatchThumbprint(c.Thumbprint, thumb)))
            {
                MessageBox.Show(Window.GetWindow(this), "该证书已经在证书黑名单中。", "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            bool addedToStore = CertificateService.AddToUntrustedStore(cert, out string err1);
            if (err1.Length > 0)
                S.Log.Write("证书", "加入「不受信任的证书」存储失败：" + err1);
            CertRule rule = CertificateService.ToRule(cert, sourceFile);
            if (!string.IsNullOrEmpty(displayName)) rule.DisplayName = displayName;
            rule.AddedToUntrustedStore = addedToStore;
            if (!S.Rules.AddCertRule(rule))
            {
                if (addedToStore) CertificateService.RemoveFromUntrustedStore(thumb, out _);
                MessageBox.Show(Window.GetWindow(this), "添加失败：证书规则重复或数据无效。", "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            S.Log.Write("证书", $"添加证书黑名单「{rule.DisplayName}」：{rule.Subject}；SHA1 指纹 {thumb}；" + (addedToStore ? "已加入「不受信任的证书」存储。" : "该证书此前已在「不受信任的证书」存储中。"));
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
            if (!((sender as CheckBox)?.DataContext is CertRow row)) return;
            bool enable = (sender as CheckBox)?.IsChecked == true;
            CertRule rule = row.Rule;
            if (!enable && !SecurityGate.ConfirmSensitive(Window.GetWindow(this), "停用证书规则「" + rule.DisplayName + "」"))
            {
                Reload();
                return;
            }
            if (enable)
            {
                try
                {
                    using X509Certificate2 cert = CertificateService.FromRule(rule);
                    bool added = CertificateService.AddToUntrustedStore(cert, out string err);
                    if (err.Length > 0) S.Log.Write("证书", "加入「不受信任的证书」存储失败：" + err);
                    if (added) S.Rules.SetCertRuleUntrustedFlag(rule.Id, true);
                }
                catch (Exception ex) { S.Log.Write("证书", "读取证书失败：" + ex.Message); }
            }
            else if (rule.AddedToUntrustedStore)
            {
                CertificateService.RemoveFromUntrustedStore(rule.Thumbprint, out _);
                S.Rules.SetCertRuleUntrustedFlag(rule.Id, false);
            }
            S.Rules.SetCertRuleEnabled(rule.Id, enable);
            S.Log.Write("证书", $"{(enable ? "启用" : "停用")}证书规则「{rule.DisplayName}」。");
            if (enable && S.Settings.Current.TerminateRunningOnAdd) GuardServiceManager.RequestRescan();
            await SyncPolicyAsync();
        }

        private async void Delete_Click(object sender, RoutedEventArgs e)
        {
            if (!((sender as Button)?.DataContext is CertRow row)) return;
            CertRule rule = row.Rule;
            var answer = MessageBox.Show(Window.GetWindow(this), $"确定删除这条证书规则并恢复信任吗？\n\n{rule.Subject}\n指纹：{rule.Thumbprint}", "删除证书规则",
                MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (answer != MessageBoxResult.Yes) return;
            if (!SecurityGate.ConfirmSensitive(Window.GetWindow(this), "删除证书规则「" + rule.DisplayName + "」")) return;
            if (rule.AddedToUntrustedStore)
                CertificateService.RemoveFromUntrustedStore(rule.Thumbprint, out _);
            S.Rules.RemoveCertRule(rule.Id);
            S.Log.Write("证书", $"删除证书规则「{rule.DisplayName}」（{rule.Thumbprint}）" + (rule.AddedToUntrustedStore ? "，已从「不受信任的证书」存储移除。" : "。"));
            await SyncPolicyAsync();
        }
    }
}
