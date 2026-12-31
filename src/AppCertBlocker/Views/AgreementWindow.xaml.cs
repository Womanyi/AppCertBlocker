using System;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows;

namespace AppCertBlocker.Views
{
    public partial class AgreementWindow : Window
    {
        private readonly bool _requireConsent;

        /// <param name="requireConsent">true = 首次启动的同意界面；false = 只读查看（关于页入口）。</param>
        public AgreementWindow(bool requireConsent = true)
        {
            InitializeComponent();
            _requireConsent = requireConsent;
            AgreementBox.Text = LoadAgreement();

            if (!requireConsent)
            {
                Title = "用户协议与免责声明";
                AgreeCheck.Visibility = Visibility.Collapsed;
                DeclineBtn.Visibility = Visibility.Collapsed;
                AcceptBtn.Content = "关闭";
                AcceptBtn.IsEnabled = true;
            }
            else
            {
                AcceptBtn.IsEnabled = false;
                AgreeCheck.Checked += (_, __) => AcceptBtn.IsEnabled = true;
                AgreeCheck.Unchecked += (_, __) => AcceptBtn.IsEnabled = false;
            }
            AcceptBtn.Click += (_, __) => { DialogResult = true; };
            DeclineBtn.Click += (_, __) => { DialogResult = false; };
        }

        private static string LoadAgreement()
        {
            try
            {
                using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("AppCertBlocker.Resources.Agreement.txt");
                if (stream != null)
                {
                    using var reader = new StreamReader(stream, Encoding.UTF8);
                    return reader.ReadToEnd();
                }
            }
            catch { }
            return "未能加载用户协议文本，请查看源码仓库中的 docs/用户协议与免责声明.md。";
        }
    }
}
