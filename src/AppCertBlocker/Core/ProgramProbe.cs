using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AppCertBlocker.Core
{
    public sealed class ProgramInfo
    {
        public string FilePath { get; set; } = "";
        public string FileName { get; set; } = "";
        public long Size { get; set; }
        public string Sha256 { get; set; } = "";
        public bool HasSignature { get; set; }
        public string? SignerSubject { get; set; }
        public string? SignerThumbprint { get; set; }
        public bool IsProtected { get; set; }
    }

    /// <summary>读取可执行文件的信息：大小、SHA256、签名者证书。</summary>
    public static class ProgramProbe
    {
        public static ProgramInfo Probe(string path)
        {
            var info = new ProgramInfo
            {
                FilePath = RuleMatcher.NormalizePath(path),
                FileName = Path.GetFileName(path),
                IsProtected = ProtectedProcesses.IsProtectedTarget(path, AppDomain.CurrentDomain.BaseDirectory)
            };
            try
            {
                var fi = new FileInfo(path);
                info.Size = fi.Exists ? fi.Length : 0;
                info.Sha256 = ComputeSha256(path);
            }
            catch { }
            var cert = CertificateService.TryExtractSigner(path);
            if (cert != null)
            {
                info.HasSignature = true;
                info.SignerSubject = cert.Subject;
                info.SignerThumbprint = RuleMatcher.CleanHex(cert.Thumbprint).ToUpperInvariant();
                cert.Dispose();
            }
            return info;
        }

        public static string ComputeSha256(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var sha = SHA256.Create();
                return Compat.ToHex(sha.ComputeHash(fs));
            }
            catch { return ""; }
        }

        public static string? GetSignerThumbprint(string path)
        {
            var cert = CertificateService.TryExtractSigner(path);
            if (cert == null) return null;
            try { return RuleMatcher.CleanHex(cert.Thumbprint).ToUpperInvariant(); }
            finally { cert.Dispose(); }
        }
    }
}
