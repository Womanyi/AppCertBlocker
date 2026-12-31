using System;
using System.Windows;
using System.Windows.Input;
using AppCertBlocker.Core;

namespace AppCertBlocker.Views
{
    /// <summary>敏感操作前的二次密码验证窗口（密码不正确时保持打开，可重试）。</summary>
    public partial class PasswordPromptWindow : Window
    {
        public PasswordPromptWindow(string actionName)
        {
            InitializeComponent();
            ActionText.Text = "执行「" + actionName + "」需要再次输入密码确认。";
            Loaded += (_, __) => { try { PasswordBox.Focus(); } catch { } };
        }

        private void Confirm_Click(object sender, RoutedEventArgs e)
        {
            if (PasswordService.Verify(App.Services.Settings.Current, PasswordBox.Password, DateTime.Today))
            {
                DialogResult = true;
                return;
            }
            ErrorText.Text = "密码不正确，请重试。";
            ErrorText.Visibility = Visibility.Visible;
            try { PasswordBox.SelectAll(); PasswordBox.Focus(); } catch { }
        }
    }
}
