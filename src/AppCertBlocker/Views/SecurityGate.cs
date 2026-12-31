using System.Windows;

namespace AppCertBlocker.Views
{
    /// <summary>敏感操作的二次密码验证入口。未启用密码保护时直接放行。</summary>
    public static class SecurityGate
    {
        public static bool ConfirmSensitive(Window? owner, string actionName)
        {
            var settings = App.Services?.Settings?.Current;
            if (settings == null || !settings.PasswordProtectionEnabled) return true;
            var dlg = new PasswordPromptWindow(actionName);
            if (owner != null && owner.IsVisible) dlg.Owner = owner;
            return dlg.ShowDialog() == true;
        }
    }
}
