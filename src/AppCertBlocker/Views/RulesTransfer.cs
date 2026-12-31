using System;
using System.Threading.Tasks;
using System.Windows;
using AppCertBlocker.Core;
using Microsoft.Win32;

namespace AppCertBlocker.Views
{
    /// <summary>
    /// 规则的导出 / 导入：导出一个 JSON（包含应用黑名单规则与证书黑名单规则），
    /// 在应用页、证书页与设置页的按钮共用；导入前会做重复 / 无效 / 受保护条目过滤，并按需触发敏感操作密码验证。
    /// </summary>
    public static class RulesTransfer
    {
        private static AppServices S => App.Services;

        public static void Export(Window? owner)
        {
            var dlg = new SaveFileDialog
            {
                Title = "导出规则",
                Filter = "AppCertBlocker 规则 (*.json)|*.json|所有文件 (*.*)|*.*",
                FileName = "AppCertBlocker-rules-" + DateTime.Now.ToString("yyyyMMdd") + ".json"
            };
            if (dlg.ShowDialog(owner) != true) return;
            try
            {
                S.Rules.ExportTo(dlg.FileName);
                S.Log.Write("规则", "已导出规则到：" + dlg.FileName);
                MessageBox.Show(owner, "规则已导出（包含应用黑名单与证书黑名单）：\n" + dlg.FileName, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(owner, "导出失败：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        public static async Task ImportAsync(Window? owner)
        {
            var dlg = new OpenFileDialog
            {
                Title = "导入规则",
                Filter = "规则文件 (*.json)|*.json|所有文件 (*.*)|*.*"
            };
            if (dlg.ShowDialog(owner) != true) return;
            if (!SecurityGate.ConfirmSensitive(owner, "导入规则")) return;
            try
            {
                var (addedApps, addedCerts, skipped) = S.Rules.ImportFrom(dlg.FileName);
                S.Log.Write("规则", $"导入规则：新增应用 {addedApps} 条、证书 {addedCerts} 条，跳过 {skipped} 条。");
                MessageBox.Show(owner,
                    $"导入完成：\n新增应用规则 {addedApps} 条\n新增证书规则 {addedCerts} 条\n跳过 {skipped} 条（重复、无效或受保护）",
                    "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Information);
                if (S.Settings.Current.TerminateRunningOnAdd) GuardServiceManager.RequestRescan();
                if (S.Srp.IsEnabled)
                {
                    var result = await Task.Run(() => S.Srp.Sync());
                    if (!result.ok) MessageBox.Show(owner, result.message, "系统策略同步", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(owner, "导入失败：" + ex.Message, "AppCertBlocker", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
    }
}
