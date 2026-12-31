using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using AppCertBlocker.Core;
using AppCertBlocker.Models;

namespace AppCertBlocker.Tests
{
    /// <summary>
    /// 真实集成测试：会短暂修改本机 SRP 系统策略（启用后立即还原）并结束一个测试进程。
    /// 用法：AppCertBlocker.Tests.exe --integration
    /// 环境变量 ACB_LAB_EXE = 已签名的测试 exe，ACB_LAB_CER = 对应证书的 DER 文件。
    /// </summary>
    internal static class IntegrationTests
    {
        private static string? _labExe, _labCer;

        public static void Run(string root)
        {
            _labExe = Environment.GetEnvironmentVariable("ACB_LAB_EXE");
            _labCer = Environment.GetEnvironmentVariable("ACB_LAB_CER");
            if (!SrpPolicyManager.IsAdministrator())
            {
                Program.Skip("集成测试（需要管理员权限）");
            }
            else if (string.IsNullOrEmpty(_labExe) || !File.Exists(_labExe) || string.IsNullOrEmpty(_labCer) || !File.Exists(_labCer))
            {
                Program.Skip("集成测试（需要 ACB_LAB_EXE 与 ACB_LAB_CER 指向已签名测试程序及其证书）");
            }
            else
            {
                TestSrpPathRule(root);
                TestSrpCertRule(root);
            }
            TestGuard(root);
        }

        private static void TestSrpPathRule(string root)
        {
            string state = Path.Combine(root, "it-path-srp.json");
            var rules = new RuleStore(Path.Combine(root, "it-path-rules.json"));
            var log = new LogService(Path.Combine(root, "it-path-logs"));
            var srp = new SrpPolicyManager(state, rules, log);
            if (!WaitCanRun(_labExe!, 6000)) { Program.Skip("集成：SRP 路径规则（测试 exe 本身无法运行）"); return; }
            try
            {
                rules.AddAppRule(new AppRule { Kind = RuleKind.Path, Value = _labExe!, DisplayName = "labtarget.exe" });
                var res = srp.Enable();
                string dump = DumpSafer() + "\nEnable message: " + res.message + "\nLog:\n" + string.Join("\n", log.Snapshot().Select(e => e.LineText));
                Program.Run("集成：SRP 路径规则写入并被系统拦截", () =>
                {
                    Check.True(res.ok, res.message);
                    Check.True(srp.IsEnabled, "状态文件应存在");
                    Check.True(WaitBlocked(_labExe!, 6000), "启用后测试 exe 应被系统策略阻止。当前策略：\n" + dump);
                });
                var res2 = srp.Disable();
                Program.Run("集成：解除 SRP 路径规则后测试 exe 恢复运行", () =>
                {
                    Check.True(res2.ok, res2.message);
                    Check.False(srp.IsEnabled, "状态文件应被删除");
                    Check.True(WaitCanRun(_labExe!, 6000), "解除后测试 exe 应能运行");
                });
            }
            finally { try { if (srp.IsEnabled) srp.Disable(); } catch { } }
        }

        private static void TestSrpCertRule(string root)
        {
            string state = Path.Combine(root, "it-cert-srp.json");
            var rules = new RuleStore(Path.Combine(root, "it-cert-rules.json"));
            var log = new LogService(Path.Combine(root, "it-cert-logs"));
            var srp = new SrpPolicyManager(state, rules, log);
            if (!WaitCanRun(_labExe!, 6000)) { Program.Skip("集成：SRP 证书规则（测试 exe 本身无法运行）"); return; }
            try
            {
                using X509Certificate2 cert = CertificateService.LoadCertificate(_labCer!);
                CertRule cr = CertificateService.ToRule(cert, _labExe);
                rules.AddCertRule(cr);
                var res = srp.Enable();
                string dump = DumpSafer() + "\nEnable message: " + res.message + "\nLog:\n" + string.Join("\n", log.Snapshot().Select(e => e.LineText));
                Program.Run("集成：SRP 证书规则写入策略证书存储并拦截签名 exe", () =>
                {
                    Check.True(res.ok, res.message);
                    Check.True(CertificateService.IsInPolicyStore(cr.Thumbprint), "证书应已写入策略证书存储");
                    Check.True(WaitBlocked(_labExe!, 6000), "启用后测试 exe 应被证书规则阻止。当前策略：\n" + dump);
                });
                var res2 = srp.Disable();
                Program.Run("集成：解除 SRP 证书规则后恢复", () =>
                {
                    Check.True(res2.ok, res2.message);
                    Check.False(CertificateService.IsInPolicyStore(cr.Thumbprint), "策略证书应已移除");
                    Check.True(WaitCanRun(_labExe!, 6000), "解除后测试 exe 应能运行");
                });
            }
            finally { try { if (srp.IsEnabled) srp.Disable(); } catch { } }
        }

        private static void TestGuard(string root)
        {
            string dir = Path.Combine(root, "guard");
            Directory.CreateDirectory(dir);
            string ping = Path.Combine(Environment.SystemDirectory, "ping.exe");
            string target = Path.Combine(dir, "guardtest.exe");
            if (!File.Exists(ping)) { Program.Skip("集成：守护层（找不到 ping.exe）"); return; }
            File.Copy(ping, target, true);
            string sha = ProgramProbe.ComputeSha256(target);
            Check.Equal("64", sha.Length.ToString());

            var rules = new RuleStore(Path.Combine(dir, "rules.json"));
            rules.AddAppRule(new AppRule { Kind = RuleKind.Sha256, Value = sha, DisplayName = "guardtest.exe" });
            var settings = new SettingsStore(Path.Combine(dir, "settings.json"));
            settings.Update(s => s.KillOnDetect = false);
            var log = new LogService(Path.Combine(dir, "logs"));
            Process? proc = null;
            ProcessGuard? guard = null;
            try
            {
                var psi = new ProcessStartInfo { FileName = target, Arguments = "-n 60 127.0.0.1", UseShellExecute = false, CreateNoWindow = true };
                proc = Process.Start(psi);
                if (proc == null) { Program.Skip("集成：守护层（无法启动测试进程）"); return; }
                Thread.Sleep(400);
                guard = new ProcessGuard(rules, settings, log, Path.Combine(root, "guard-appdir"));
                guard.RescanAll();
                string text1 = string.Join("\n", log.Snapshot().Select(e => e.Message));
                Program.Run("集成：守护层检测到命中 SHA256 规则的进程（仅记录模式）", () =>
                {
                    Check.True(text1.Contains("仅记录，未结束"), "日志应记录仅记录模式");
                    Check.False(proc.HasExited, "仅记录模式下进程不应被结束");
                });

                settings.Update(s => s.KillOnDetect = true);
                guard.RescanAll();
                Thread.Sleep(1500);
                string text2 = string.Join("\n", log.Snapshot().Select(e => e.Message));
                Program.Run("集成：守护层结束被拉黑的进程", () =>
                {
                    Check.True(proc.HasExited, "进程应被结束");
                    Check.True(text2.Contains("已结束被拉黑的进程"), "日志应记录已结束");
                });
            }
            catch (Exception ex)
            {
                Program.Run("集成：守护层测试", () => { throw new Exception(ex.Message); });
            }
            finally
            {
                try { guard?.Dispose(); } catch { }
                try { if (proc != null && !proc.HasExited) proc.Kill(); } catch { }
                try { proc?.Dispose(); } catch { }
            }
        }

        /// <summary>
        /// 通过 WMI 服务（WmiPrvSE.exe）创建一个全新的 cmd 来启动目标。
        /// SRP 的判定会在进程树中缓存：如果调用进程自己之前放行过目标，它的子进程也会继续放行。
        /// WMI 服务不在测试进程的进程树里，能代表「资源管理器/新会话首次启动」的真实场景。
        /// </summary>
        private static (bool startedOk, bool blocked) RunViaFreshCmd(string exe)
        {
            string id = Guid.NewGuid().ToString("N");
            string outFile = Path.Combine(Path.GetTempPath(), "acb-it-" + id + ".txt");
            string wrapper = Path.Combine(Path.GetTempPath(), "acb-it-" + id + ".cmd");
            try
            {
                File.WriteAllText(wrapper,
                    "@echo off\r\n\"" + exe + "\" > \"" + outFile + "\" 2>&1\r\necho EXIT:%errorlevel%>> \"" + outFile + "\"\r\n",
                    System.Text.Encoding.Default);
                using (var cls = new System.Management.ManagementClass("Win32_Process"))
                {
                    var inParams = cls.GetMethodParameters("Create");
                    inParams["CommandLine"] = "cmd.exe /c \"\"" + wrapper + "\"\"";
                    using var outParams = cls.InvokeMethod("Create", inParams, null);
                    uint ret = Convert.ToUInt32(outParams?["ReturnValue"] ?? 1u);
                    if (ret != 0) return (false, false);
                }
                string text = "";
                var sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < 6000)
                {
                    try
                    {
                        if (File.Exists(outFile))
                        {
                            text = File.ReadAllText(outFile, System.Text.Encoding.Default);
                            if (text.IndexOf("EXIT:", StringComparison.Ordinal) >= 0) break;
                        }
                    }
                    catch { }
                    Thread.Sleep(150);
                }
                bool blocked = text.IndexOf("blocked by group policy", StringComparison.OrdinalIgnoreCase) >= 0
                    || text.IndexOf("组策略", StringComparison.OrdinalIgnoreCase) >= 0
                    || text.IndexOf("Software Restriction", StringComparison.OrdinalIgnoreCase) >= 0;
                bool ok = text.IndexOf("EXIT:0", StringComparison.Ordinal) >= 0 && !blocked;
                return (ok, blocked);
            }
            catch { return (false, false); }
            finally
            {
                try { File.Delete(wrapper); } catch { }
                try { File.Delete(outFile); } catch { }
            }
        }

        private static bool CanRun(string exe) => RunViaFreshCmd(exe).startedOk;

        private static string DumpSafer()
        {
            var sb = new System.Text.StringBuilder();
            try
            {
                using var root = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers");
                if (root == null) return "(CodeIdentifiers 不存在)";
                DumpKey(root, "", sb, 0);
                sb.AppendLine("policy cert exists=" + CertificateService.IsInPolicyStore(
                    Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("x")).Length > 0 ? Environment.GetEnvironmentVariable("ACB_LAB_THUMB") ?? "" : ""));
            }
            catch (Exception ex) { sb.AppendLine("dump error " + ex.Message); }
            return sb.ToString();
        }

        private static void DumpKey(Microsoft.Win32.RegistryKey key, string indent, System.Text.StringBuilder sb, int depth)
        {
            if (depth > 4) return;
            foreach (string name in key.GetValueNames())
            {
                object? v = key.GetValue(name, null, Microsoft.Win32.RegistryValueOptions.DoNotExpandEnvironmentNames);
                string text = v is string[] arr ? string.Join("|", arr) : (v is byte[] bytes ? "bytes(" + bytes.Length + ")" : (v?.ToString() ?? "null"));
                sb.AppendLine(indent + name + " = " + (text.Length > 120 ? text.Substring(0, 120) + "…" : text));
            }
            foreach (string sub in key.GetSubKeyNames())
            {
                sb.AppendLine(indent + "[" + sub + "]");
                using var child = key.OpenSubKey(sub);
                if (child != null) DumpKey(child, indent + "  ", sb, depth + 1);
            }
        }

        private static bool WaitBlocked(string exe, int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (IsBlockedAtLaunch(exe)) return true;
                Thread.Sleep(300);
            }
            return false;
        }

        private static bool WaitCanRun(string exe, int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (CanRun(exe)) return true;
                Thread.Sleep(300);
            }
            return false;
        }

        private static bool IsBlockedAtLaunch(string exe)
        {
            return RunViaFreshCmd(exe).blocked;
        }
    }
}
