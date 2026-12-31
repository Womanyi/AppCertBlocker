using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AppCertBlocker.Models;
using Microsoft.Win32;

namespace AppCertBlocker.Core
{
    /// <summary>证书读取、提取、写入/移除证书存储与系统策略证书存储。</summary>
    public static class CertificateService
    {
        private const string PolicyCertSubKey = @"SOFTWARE\Policies\Microsoft\SystemCertificates\Disallowed\Certificates\";

        private static readonly HashSet<string> ExecutableExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".msi", ".sys", ".scr", ".com", ".ps1", ".cab"
        };

        /// <summary>是否是可执行文件 / 可提取签名者证书的文件类型（exe、dll、msi、sys、scr、com、ps1、cab）。</summary>
        public static bool IsExecutableFile(string path)
        {
            return !string.IsNullOrEmpty(path) && ExecutableExtensions.Contains(Path.GetExtension(path));
        }

        /// <summary>从 .cer/.crt/.der/.pem/.pfx/.p12 读取证书（只取证书，不保存私钥）。</summary>
        public static X509Certificate2 LoadCertificate(string path, string? password = null)
        {
            string ext = Path.GetExtension(path).ToLowerInvariant();
            if (ext == ".pfx" || ext == ".p12")
                return new X509Certificate2(path, password, X509KeyStorageFlags.EphemeralKeySet);
            if (ext == ".pem")
            {
                string text = File.ReadAllText(path);
                const string begin = "-----BEGIN CERTIFICATE-----";
                const string end = "-----END CERTIFICATE-----";
                int s = text.IndexOf(begin, StringComparison.Ordinal);
                int e = text.IndexOf(end, StringComparison.Ordinal);
                if (s < 0 || e < 0 || e <= s) throw new CryptographicException("不是有效的 PEM 证书文件。");
                string body = text.Substring(s + begin.Length, e - s - begin.Length)
                    .Replace("\r", "").Replace("\n", "").Replace(" ", "").Trim();
                return new X509Certificate2(Convert.FromBase64String(body));
            }
            return new X509Certificate2(path);
        }

        /// <summary>提取 PE 文件（exe/dll）内嵌的签名者证书；未签名或格式不支持时返回 null。</summary>
        public static X509Certificate2? TryExtractSigner(string filePath)
        {
            try
            {
                using X509Certificate cert = X509Certificate.CreateFromSignedFile(filePath);
                return new X509Certificate2(cert);
            }
            catch
            {
                return null;
            }
        }

        public static string CertSha256(X509Certificate2 cert)
        {
            return Compat.Sha256Hex(cert.RawData);
        }

        public static CertRule ToRule(X509Certificate2 cert, string? sourceFile = null)
        {
            return new CertRule
            {
                Thumbprint = RuleMatcher.CleanHex(cert.Thumbprint).ToUpperInvariant(),
                Sha256 = CertSha256(cert),
                Subject = cert.Subject,
                Issuer = cert.Issuer,
                SerialNumber = cert.SerialNumber,
                NotBefore = cert.NotBefore,
                NotAfter = cert.NotAfter,
                RawBase64 = Convert.ToBase64String(cert.RawData),
                DisplayName = sourceFile != null ? Path.GetFileName(sourceFile) : cert.GetNameInfo(X509NameType.SimpleName, false),
                AddedToUntrustedStore = false
            };
        }

        public static X509Certificate2 FromRule(CertRule rule)
        {
            return new X509Certificate2(Convert.FromBase64String(rule.RawBase64));
        }

        /// <summary>证书是否在「本地计算机\不受信任的证书」存储中。</summary>
        public static bool IsInUntrustedStore(string thumbprint)
        {
            try
            {
                using var store = new X509Store(StoreName.Disallowed, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadOnly);
                return store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false).Count > 0;
            }
            catch { return false; }
        }

        /// <summary>
        /// 加入「本地计算机\不受信任的证书」存储。
        /// 返回 true 表示由本次操作新加入（删除规则时才应移除）；已存在则返回 false。
        /// </summary>
        public static bool AddToUntrustedStore(X509Certificate2 cert, out string error)
        {
            error = "";
            try
            {
                using var store = new X509Store(StoreName.Disallowed, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadWrite);
                var existing = store.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, false);
                if (existing.Count > 0) return false;
                store.Add(cert);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static bool RemoveFromUntrustedStore(string thumbprint, out string error)
        {
            error = "";
            try
            {
                using var store = new X509Store(StoreName.Disallowed, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadWrite);
                var existing = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
                foreach (var c in existing) store.Remove(c);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static bool IsInPolicyStore(string thumbprint)
        {
            try
            {
                string key = PolicyCertSubKey + RuleMatcher.CleanHex(thumbprint).ToUpperInvariant();
                using var k = Registry.LocalMachine.OpenSubKey(key);
                return k != null;
            }
            catch { return false; }
        }

        /// <summary>写入 SRP 策略证书存储（HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\Disallowed）。</summary>
        public static bool InstallPolicyCert(string thumbprint, string rawBase64, out string error)
        {
            error = "";
            string? tempFile = null;
            try
            {
                Directory.CreateDirectory(AppPaths.TempDir);
                tempFile = Path.Combine(AppPaths.TempDir, Guid.NewGuid().ToString("N") + ".cer");
                File.WriteAllBytes(tempFile, Convert.FromBase64String(rawBase64));
                var (code, output) = RunCertUtil(new[] { "-addstore", "-gp", "-f", "Disallowed", tempFile });
                if (!IsInPolicyStore(thumbprint))
                {
                    error = $"certutil 写入失败（退出码 {code}）：{output.Trim()}";
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally
            {
                try { if (tempFile != null && File.Exists(tempFile)) File.Delete(tempFile); } catch { }
            }
        }

        public static bool RemovePolicyCert(string thumbprint, out string error)
        {
            error = "";
            try
            {
                string clean = RuleMatcher.CleanHex(thumbprint).ToUpperInvariant();
                if (!IsInPolicyStore(clean)) return true;
                var (code, output) = RunCertUtil(new[] { "-delstore", "-gp", "Disallowed", clean });
                if (IsInPolicyStore(clean))
                {
                    error = $"certutil 移除失败（退出码 {code}）：{output.Trim()}";
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static (int code, string output) RunCertUtil(string[] args)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "certutil.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            psi.Arguments = string.Join(" ", args.Select(a => Compat.QuoteArg(a)));
            using var p = Process.Start(psi) ?? throw new InvalidOperationException("无法启动 certutil.exe");
            string stdout = p.StandardOutput.ReadToEnd();
            string stderr = p.StandardError.ReadToEnd();
            if (!p.WaitForExit(30000))
            {
                try { p.Kill(); } catch { }
                return (-1, "certutil 超时");
            }
            return (p.ExitCode, stdout + stderr);
        }
    }
}
