using System;
using Microsoft.Win32;

namespace AppCertBlocker.Core
{
    /// <summary>开机自启：写入 HKLM\...\CurrentVersion\Run，登录后以 --minimized 启动守护。</summary>
    public sealed class StartupService
    {
        private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        private const string ValueName = "AppCertBlocker";

        private readonly string _exePath;

        public StartupService(string? exePath = null)
        {
            _exePath = exePath ?? Compat.ExecutablePath();
        }

        public void Apply(bool enabled)
        {
            try
            {
                using RegistryKey key = Registry.LocalMachine.CreateSubKey(RunKey, true);
                if (enabled && !string.IsNullOrEmpty(_exePath))
                    key.SetValue(ValueName, $"\"{_exePath}\" --minimized", RegistryValueKind.String);
                else
                    key.DeleteValue(ValueName, false);
            }
            catch { }
        }

        public void Remove() => Apply(false);
    }
}
