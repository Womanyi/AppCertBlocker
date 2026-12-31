using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AppCertBlocker.Core;
using AppCertBlocker.Models;

namespace AppCertBlocker.Tests
{
    internal static class Program
    {
        public static int Passed, Failed, Skipped;

        private static int Main(string[] args)
        {
            if (args.Length >= 2 && args[0] == "--parse")
            {
                try
                {
                    var db = JsonFile.CreateSerializer().Deserialize<RuleDatabase>(File.ReadAllText(args[1], Encoding.UTF8));
                    Console.WriteLine("OK apps=" + db.AppRules.Count + " certs=" + db.CertRules.Count);
                }
                catch (Exception ex) { Console.WriteLine("PARSE ERROR: " + ex.ToString()); }
                return 0;
            }
            bool integration = args.Any(a => string.Equals(a, "--integration", StringComparison.OrdinalIgnoreCase));
            string root = Path.Combine(Path.GetTempPath(), "AppCertBlocker-tests-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(root);
            AppPaths.Root = root;
            try
            {
                UnitTests(root);
                if (integration) IntegrationTests.Run(root);
            }
            finally
            {
                try { Directory.Delete(root, true); } catch { }
            }
            Console.WriteLine();
            Console.WriteLine($"结果：通过 {Passed}，失败 {Failed}，跳过 {Skipped}");
            return Failed == 0 ? 0 : 1;
        }

        private static void UnitTests(string root)
        {
            Run("路径规则：精确匹配与大小写", () =>
            {
                Check.True(RuleMatcher.MatchPath(@"C:\Tool\a.exe", @"C:\Tool\a.exe"), "同一路径应匹配");
                Check.True(RuleMatcher.MatchPath(@"C:\Tool\a.exe", @"c:\tool\A.EXE"), "应忽略大小写");
                Check.False(RuleMatcher.MatchPath(@"C:\Tool\a.exe", @"C:\Tool\a.exe.bak"), "不应前缀误匹配");
                Check.False(RuleMatcher.MatchPath(@"C:\Tool\a.exe", @"C:\Tool\ab.exe"), "不同文件名不匹配");
            });
            Run("路径规则：目录规则匹配子目录且不误伤同名前缀目录", () =>
            {
                Check.True(RuleMatcher.MatchPath(@"C:\Tool\", @"C:\Tool\a.exe"), "目录下文件应匹配");
                Check.True(RuleMatcher.MatchPath(@"C:\Tool\", @"C:\Tool\sub\b.exe"), "子目录文件应匹配");
                Check.False(RuleMatcher.MatchPath(@"C:\Tool\", @"C:\Tool2\a.exe"), "Tool2 不应匹配 Tool");
            });
            Run("文件名规则 / SHA256 / 证书指纹匹配", () =>
            {
                Check.True(RuleMatcher.MatchFileName("demo.exe", @"C:\A\DEMO.EXE"), "文件名忽略大小写");
                Check.False(RuleMatcher.MatchFileName("demo.exe", @"C:\A\demo.exe.bak"), "仅比较文件名");
                string hash = new string('A', 64);
                Check.True(RuleMatcher.MatchSha256(hash, hash.ToLowerInvariant()), "SHA256 忽略大小写");
                Check.False(RuleMatcher.MatchSha256(hash, new string('B', 64)), "不同摘要不匹配");
                Check.True(RuleMatcher.MatchThumbprint("AB:cd:EF", "ABCDEF"), "指纹忽略分隔符和大小写");
                Check.False(RuleMatcher.MatchThumbprint("", "ABCDEF"), "空规则不匹配");
            });
            Run("Compat：命令行加引号与全路径判断", () =>
            {
                Check.Equal("\"C:\\a b\\c.cer\"", Compat.QuoteArg(@"C:\a b\c.cer"));
                Check.Equal("plain", Compat.QuoteArg("plain"));
                Check.True(Compat.IsFullyQualifiedPath(@"D:\x\y.exe"), "盘符路径应为绝对路径");
                Check.False(Compat.IsFullyQualifiedPath(@"x\y.exe"), "相对路径应被识别");
            });
            Run("受保护进程与目录", () =>
            {
                Check.True(ProtectedProcesses.IsProtectedProcessName("explorer.exe"), "explorer 受保护");
                Check.True(ProtectedProcesses.IsProtectedProcessName("AppCertBlocker.exe"), "自身受保护");
                Check.True(ProtectedProcesses.IsProtectedProcessName("lsass"), "无扩展名也识别");
                Check.False(ProtectedProcesses.IsProtectedProcessName("notepad.exe"), "普通程序不受保护");
                string sys = Environment.SystemDirectory;
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string appDir = AppDomain.CurrentDomain.BaseDirectory;
                Check.True(ProtectedProcesses.IsProtectedTarget(Path.Combine(sys, "notepad.exe"), appDir), "System32 下应受保护");
                Check.True(ProtectedProcesses.IsProtectedTarget(@"C:\", appDir), "盘符根目录应受保护");
                Check.True(ProtectedProcesses.IsProtectedTarget(pf, appDir), "Program Files 根目录应受保护");
                Check.True(ProtectedProcesses.IsProtectedTarget(Path.Combine(appDir, "x.exe"), appDir), "自身目录应受保护");
                Check.False(ProtectedProcesses.IsProtectedTarget(Path.Combine(pf, "SomeApp", "app.exe"), appDir), "Program Files 下的具体应用应允许");
            });
            Run("RuleStore：新增 / 去重 / 校验 / 启停 / 持久化 / 导入导出", () =>
            {
                string path = Path.Combine(root, "rules.json");
                var store = new RuleStore(path);
                string exe = Path.Combine(root, "demo.exe");
                var r1 = new AppRule { Kind = RuleKind.Path, Value = exe, DisplayName = "demo.exe" };
                Check.True(store.AddAppRule(r1), "应成功新增路径规则");
                Check.False(store.AddAppRule(new AppRule { Kind = RuleKind.Path, Value = exe }), "重复规则应被拒绝");
                Check.False(store.AddAppRule(new AppRule { Kind = RuleKind.Path, Value = Path.Combine(root, "*.exe") }), "通配符应被拒绝");
                Check.False(store.AddAppRule(new AppRule { Kind = RuleKind.Sha256, Value = "xyz" }), "非法摘要应被拒绝");
                Check.True(store.AddAppRule(new AppRule { Kind = RuleKind.FileName, Value = "dummy-tool.exe", DisplayName = "dummy-tool.exe" }), "文件名规则");
                Check.True(store.AddAppRule(new AppRule { Kind = RuleKind.Sha256, Value = new string('a', 64), DisplayName = "hash-rule" }), "SHA256 规则");
                Check.Equal("3", store.SnapshotAppRules().Count.ToString());
                Check.True(store.SetAppRuleEnabled(r1.Id, false), "停用规则");
                Check.Equal("False", store.SnapshotAppRules().First(r => r.Id == r1.Id).Enabled.ToString());
                Check.Equal("Path", JsonFile.Load(path, () => new RuleDatabase()).AppRules.First(r => r.Id == r1.Id).Kind.ToString());
                var reloaded = new RuleStore(path);
                Check.Equal("3", reloaded.SnapshotAppRules().Count.ToString());
                string export = Path.Combine(root, "export.json");
                reloaded.ExportTo(export);
                var fresh = new RuleStore(Path.Combine(root, "rules2.json"));
                var (a, c, s) = fresh.ImportFrom(export);
                Check.Equal("3", a.ToString());
                Check.Equal("0", c.ToString());
                Check.Equal("0", s.ToString());
                var (a2, c2, s2) = fresh.ImportFrom(export);
                Check.Equal("0", a2.ToString());
                Check.Equal("3", s2.ToString());
            });
            Run("SettingsStore：持久化与默认值", () =>
            {
                string path = Path.Combine(root, "settings.json");
                var s = new SettingsStore(path);
                Check.True(s.Current.StartMinimized, "默认启动时最小化");
                Check.False(s.Current.ShowTrayIcon, "默认隐藏托盘图标（守护由后台服务承担）");
                Check.True(s.Current.GuardEnabled, "默认开启守护引擎开关");
                Check.False(s.Current.PasswordProtectionEnabled, "默认不启用密码保护（默认不带密码）");
                Check.False(PasswordService.HasCustomPassword(s.Current), "默认未设置自定义密码");
                s.Update(x => { x.Theme = "Light"; x.GuardEnabled = false; x.AgreementAccepted = true; });
                var s2 = new SettingsStore(path);
                Check.Equal("Light", s2.Current.Theme);
                Check.Equal("False", s2.Current.GuardEnabled.ToString());
                Check.True(s2.Current.AgreementAccepted, "同意状态已保存");
            });
            Run("SrpState：JSON 往返（含可空数值与数组）", () =>
            {
                string path = Path.Combine(root, "srp-state.json");
                var st = new SrpState
                {
                    TopKeyExisted = true,
                    DefaultLevel = 0x40000,
                    PolicyScope = 0,
                    TransparentEnabled = null,
                    AuthenticodeEnabled = 1,
                    ExecutableTypesExisted = true,
                    ExecutableTypes = new[] { "EXE", "COM" },
                    AppliedRuleIds = new List<string> { "{11111111-1111-1111-1111-111111111111}" },
                    AppliedCertThumbprints = new List<string> { "ABCDEF" }
                };
                JsonFile.Save(path, st);
                var back = JsonFile.Load(path, () => new SrpState());
                Check.Equal("262144", back.DefaultLevel.ToString());
                Check.True(back.PolicyScope == 0, "PolicyScope 往返");
                Check.True(back.TransparentEnabled == null, "null 往返");
                Check.Equal("1", back.AuthenticodeEnabled.ToString());
                Check.Equal("EXE,COM", string.Join(",", back.ExecutableTypes ?? new string[0]));
                Check.Equal("1", back.AppliedRuleIds.Count.ToString());
                Check.Equal("ABCDEF", back.AppliedCertThumbprints[0]);
            });
            Run("证书：自签证书解析 / PEM / DER / 规则往返", () =>
            {
                using var rsa = RSA.Create(2048);
                var req = new CertificateRequest("CN=AppCertBlocker Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, false));
                using var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(5));
                CertRule rule = CertificateService.ToRule(cert, "demo.exe");
                Check.Equal("64", rule.Sha256.Length.ToString());
                Check.Equal("demo.exe", rule.DisplayName);
                using var round = CertificateService.FromRule(rule);
                Check.Equal(cert.Thumbprint, round.Thumbprint);
                string der = Path.Combine(root, "test.cer");
                File.WriteAllBytes(der, cert.Export(X509ContentType.Cert));
                using var fromDer = CertificateService.LoadCertificate(der);
                Check.Equal(cert.Thumbprint, fromDer.Thumbprint);
                string pem = Path.Combine(root, "test.pem");
                string b64 = Convert.ToBase64String(cert.Export(X509ContentType.Cert), Base64FormattingOptions.InsertLineBreaks);
                File.WriteAllText(pem, "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n");
                using var fromPem = CertificateService.LoadCertificate(pem);
                Check.Equal(cert.Thumbprint, fromPem.Thumbprint);
                var db = new RuleDatabase();
                db.CertRules.Add(rule);
                string dbPath = Path.Combine(root, "certs.json");
                JsonFile.Save(dbPath, db);
                var backDb = JsonFile.Load(dbPath, () => new RuleDatabase());
                Check.Equal(rule.Thumbprint, backDb.CertRules[0].Thumbprint);
                Check.Equal(rule.RawBase64, backDb.CertRules[0].RawBase64);
                var store = new RuleStore(Path.Combine(root, "certstore.json"));
                Check.True(store.AddCertRule(rule), "新增证书规则");
                Check.False(store.AddCertRule(CertificateService.ToRule(cert, "dup.exe")), "同一证书应去重");
                Check.Equal("1", store.SnapshotCertRules().Count.ToString());
            });
            Run("LogService：写入、快照与清空", () =>
            {
                string dir = Path.Combine(root, "logs");
                var log = new LogService(dir);
                log.Write("测试", "hello");
                log.Write("守护", "world");
                Check.Equal("2", log.Snapshot().Count.ToString());
                Check.True(log.Snapshot()[1].Message == "world", "顺序保持");
                Check.True(Directory.GetFiles(dir, "app-*.log").Length > 0, "日志文件已写入");
                log.Clear();
                Check.Equal("0", log.Snapshot().Count.ToString());
            });
            Run("ProgramProbe：读取当前程序摘要", () =>
            {
                string exe = Compat.ExecutablePath();
                ProgramInfo info = ProgramProbe.Probe(exe);
                Check.Equal("64", info.Sha256.Length.ToString());
                Check.True(info.Size > 0, "文件大小");
            });
            Run("超级密码：superpassword + 明天日期（yyyy.M.d，不补零）", () =>
            {
                Check.Equal("superpassword2027.1.1", PasswordPolicy.ExpectedForDate(new DateTime(2026, 12, 31)));
                Check.Equal("superpassword2026.12.30", PasswordPolicy.ExpectedForDate(new DateTime(2026, 12, 29)));
                Check.Equal("superpassword2026.3.1", PasswordPolicy.ExpectedForDate(new DateTime(2026, 2, 28)));
                Check.Equal("superpassword2024.2.29", PasswordPolicy.ExpectedForDate(new DateTime(2024, 2, 28)));
                Check.Equal("superpassword2026.10.1", PasswordPolicy.ExpectedForDate(new DateTime(2026, 9, 30)));
                Check.True(PasswordPolicy.IsValid("superpassword2027.1.1", new DateTime(2026, 12, 31)), "正确密码应通过");
                Check.True(PasswordPolicy.IsValid("  superpassword2027.1.1  ", new DateTime(2026, 12, 31)), "首尾空白应忽略");
                Check.False(PasswordPolicy.IsValid("superpassword2027.01.01", new DateTime(2026, 12, 31)), "月日补零不应通过");
                Check.False(PasswordPolicy.IsValid("SuperPassword2027.1.1", new DateTime(2026, 12, 31)), "区分大小写");
                Check.False(PasswordPolicy.IsValid("superpassword2026.12.31", new DateTime(2026, 12, 31)), "不能用今天日期");
                Check.False(PasswordPolicy.IsValid("", new DateTime(2026, 12, 31)), "空密码不通过");
            });
            Run("密码保护：自定义密码与超级密码均可解锁，且不保存明文", () =>
            {
                var st = new AppSettings();
                DateTime today = new DateTime(2026, 12, 31);
                Check.False(st.PasswordProtectionEnabled, "默认不启用密码保护");
                Check.False(PasswordService.Verify(st, "anything", today), "未设置密码时普通输入不通过");
                Check.True(PasswordService.Verify(st, "superpassword2027.1.1", today), "未设自定义密码时超级密码可用");
                PasswordService.SetCustomPassword(st, "MyPass123!");
                Check.True(PasswordService.HasCustomPassword(st), "已设置自定义密码");
                Check.False((st.CustomPasswordHash ?? "").Contains("MyPass123!"), "哈希中不应出现明文");
                Check.False((st.CustomPasswordSalt ?? "").Contains("MyPass123!"), "盐中不应出现明文");
                Check.True(PasswordService.Verify(st, "MyPass123!", today), "自定义密码应通过");
                Check.False(PasswordService.Verify(st, "mypass123!", today), "自定义密码区分大小写");
                Check.True(PasswordService.Verify(st, "superpassword2027.1.1", today), "设置自定义密码后超级密码仍可用");
                Check.False(PasswordService.Verify(st, "superpassword2026.12.31", today), "错误日期的超级密码不通过");
                PasswordService.SetCustomPassword(st, "Another#456");
                Check.False(PasswordService.Verify(st, "MyPass123!", today), "修改后旧自定义密码失效");
                Check.True(PasswordService.Verify(st, "Another#456", today), "修改后的自定义密码可用");
                PasswordService.ClearCustomPassword(st);
                Check.False(PasswordService.HasCustomPassword(st), "清除后无自定义密码");
                Check.False(PasswordService.Verify(st, "Another#456", today), "清除后自定义密码失效");
                Check.True(PasswordService.Verify(st, "superpassword2027.1.1", today), "清除后超级密码仍可用");
            });
            Run("可执行文件识别：证书导入 / 程序选择支持 exe 等类型", () =>
            {
                foreach (string ext in new[] { ".exe", ".dll", ".msi", ".sys", ".scr", ".com", ".ps1", ".cab", ".EXE" })
                    Check.True(CertificateService.IsExecutableFile("demo" + ext), ext + " 应识别为可执行文件");
                foreach (string ext in new[] { ".cer", ".crt", ".pem", ".der", ".pfx", ".txt", ".json", "" })
                    Check.False(CertificateService.IsExecutableFile("demo" + ext), ext + " 不应识别为可执行文件");
            });
        }

        internal static void Run(string name, Action test)
        {
            try { test(); Passed++; Console.WriteLine("[PASS] " + name); }
            catch (Exception ex) { Failed++; Console.WriteLine("[FAIL] " + name + "\n       " + ex.Message); }
        }

        internal static void Skip(string name)
        {
            Skipped++;
            Console.WriteLine("[SKIP] " + name);
        }
    }

    internal static class Check
    {
        public static void True(bool condition, string message) { if (!condition) throw new Exception("断言失败：" + message); }
        public static void False(bool condition, string message) { if (condition) throw new Exception("断言失败（应为 false）：" + message); }
        public static void Equal(string expected, string actual) { if (!string.Equals(expected, actual, StringComparison.Ordinal)) throw new Exception($"期望 [{expected}]，实际 [{actual}]"); }
    }
}
