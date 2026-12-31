using System.Windows;
using AppCertBlocker.Core;

namespace AppCertBlocker.Views
{
    public enum AddChoice
    {
        Path,
        FileName,
        Sha256,
        Certificate
    }

    public partial class AddAppDialog : Window
    {
        public AddChoice SelectedChoice { get; private set; } = AddChoice.Path;

        public AddAppDialog(ProgramInfo info)
        {
            InitializeComponent();
            NameText.Text = info.FileName;
            PathText.Text = info.FilePath;
            ShaText.Text = "SHA256: " + (string.IsNullOrEmpty(info.Sha256) ? "（无法读取）" : info.Sha256);
            SignerText.Text = info.HasSignature
                ? "签名者：" + info.SignerSubject
                : "签名者：未签名（或使用目录签名，无法提取证书）";
            if (!info.HasSignature)
            {
                OptCert.IsEnabled = false;
                OptCert.ToolTip = "该文件没有可提取的内嵌签名者证书";
                CertTitle.Text = "发布者证书规则（不可用：未签名）";
            }
        }

        private void Confirm_Click(object sender, RoutedEventArgs e)
        {
            if (OptFileName.IsChecked == true) SelectedChoice = AddChoice.FileName;
            else if (OptSha256.IsChecked == true) SelectedChoice = AddChoice.Sha256;
            else if (OptCert.IsChecked == true) SelectedChoice = AddChoice.Certificate;
            else SelectedChoice = AddChoice.Path;
            DialogResult = true;
        }
    }
}
