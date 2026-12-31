using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Threading;
using AppCertBlocker.Models;
using Microsoft.Win32;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// 系统策略层：写入 Windows 软件限制策略（SRP）的「路径规则」与「证书规则」。
    /// 仅在用户主动开启时启用；启用前记录原始策略状态，关闭时还原。
    /// </summary>
    public sealed class SrpPolicyManager
    {
        private const string CodeIdentifiersKey = @"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers";
        private const uint LevelUnrestricted = 0x40000; // SAFER_LEVELID_FULLYTRUSTED = 允许

        private static readonly string[] DefaultExecutableTypes =
        {
            "ADE", "ADP", "BAS", "BAT", "CHM", "CMD", "COM", "CPL", "CRT", "EXE", "HLP", "HTA", "INF", "INS",
            "ISP", "LNK", "MDB", "MDE", "MSC", "MSI", "MSP", "MST", "OCX", "PCD", "PIF", "REG", "SCR", "SHS",
            "URL", "VB", "VBS", "WSC", "WSF", "WSH", "PS1", "PSM1", "JSE", "JS", "VBE"
        };

        private readonly string _stateFile;
        private readonly RuleStore _rules;
        private readonly LogService _log;

        public event Action? StateChanged;

        public SrpPolicyManager(string stateFile, RuleStore rules, LogService log)
        {
            _stateFile = stateFile;
            _rules = rules;
            _log = log;
        }

        public bool IsEnabled => File.Exists(_stateFile);

        public static bool IsAdministrator()
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        /// <summary>把当前规则同步写入系统策略（首次调用即启用；已启用时反复调用为同步）。</summary>
        public (bool ok, string message) Enable()
        {
            if (!IsAdministrator()) return (false, "需要管理员权限才能写入系统策略。");
            try
            {
                bool existed = File.Exists(_stateFile);
                SrpState state = JsonFile.Load(_stateFile, CaptureState);
                state.AppliedRuleIds ??= new List<string>();
                state.AppliedCertThumbprints ??= new List<string>();
                state.PreexistingCertThumbprints ??= new List<string>();

                var pathRules = _rules.SnapshotAppRules().Where(r => r.Enabled && r.Kind == RuleKind.Path).ToList();
                var certRules = _rules.SnapshotCertRules().Where(r => r.Enabled).ToList();

                using (RegistryKey? root = Registry.LocalMachine.CreateSubKey(CodeIdentifiersKey, true))
                {
                    if (root == null) return (false, "无法打开系统策略注册表项。");
                    // 只补齐缺失的顶层值；不改动别人已有的限制性配置
                    if (GetUInt(root, "DefaultLevel") == null)
                        root.SetValue("DefaultLevel", unchecked((int)LevelUnrestricted), RegistryValueKind.DWord);
                    if (GetUInt(root, "PolicyScope") == null)
                        root.SetValue("PolicyScope", 0, RegistryValueKind.DWord);
                    if (GetUInt(root, "TransparentEnabled") == null)
                        root.SetValue("TransparentEnabled", 1, RegistryValueKind.DWord);

                    string[]? types = root.GetValue("ExecutableTypes", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string[];
                    if (types == null || types.Length == 0)
                        root.SetValue("ExecutableTypes", DefaultExecutableTypes, RegistryValueKind.MultiString);
                    else if (!types.Any(t => string.Equals(t, "EXE", StringComparison.OrdinalIgnoreCase)))
                        root.SetValue("ExecutableTypes", types.Concat(new[] { "EXE" }).ToArray(), RegistryValueKind.MultiString);

                    // 实测（Windows 11 26300）：AuthenticodeEnabled 必须为 1，SRP 的路径规则才会被执行；
                    // 为 0 时连纯路径规则都不生效。因此本软件管理期间始终写 1，关闭时由 Disable 还原原值。
                    root.SetValue("AuthenticodeEnabled", 1, RegistryValueKind.DWord);

                    // 先移除本软件上一次写入的路径规则，再按当前启用集合重写
                    foreach (string id in state.AppliedRuleIds) DeleteRuleKey(root, @"0\Paths\" + id);
                    state.AppliedRuleIds.Clear();
                    foreach (AppRule r in pathRules)
                    {
                        string saferFlagsSafeId = r.Id;
                        if (!saferFlagsSafeId.StartsWith("{") || !saferFlagsSafeId.EndsWith("}")) continue;
                        using RegistryKey? rk = root.CreateSubKey(@"0\Paths\" + saferFlagsSafeId);
                        if (rk == null) continue;
                        rk.SetValue("ItemData", r.Value, RegistryValueKind.String);
                        rk.SetValue("SaferFlags", 0, RegistryValueKind.DWord);
                        rk.SetValue("Description", "AppCertBlocker: " + r.DisplayName, RegistryValueKind.String);
                        rk.SetValue("LastModified", DateTime.UtcNow.ToFileTimeUtc(), RegistryValueKind.QWord);
                        state.AppliedRuleIds.Add(saferFlagsSafeId);
                    }
                }

                // 证书规则：先移除上次写入的策略证书，再写入当前启用集合
                foreach (string thumb in state.AppliedCertThumbprints)
                    CertificateService.RemovePolicyCert(thumb, out _);
                state.AppliedCertThumbprints.Clear();
                var preexisting = new HashSet<string>(state.PreexistingCertThumbprints, StringComparer.OrdinalIgnoreCase);
                var failures = new List<string>();
                foreach (CertRule c in certRules)
                {
                    string thumb = RuleMatcher.CleanHex(c.Thumbprint).ToUpperInvariant();
                    if (preexisting.Contains(thumb)) continue;
                    if (CertificateService.IsInPolicyStore(thumb))
                    {
                        preexisting.Add(thumb);
                        if (!state.PreexistingCertThumbprints.Contains(thumb, StringComparer.OrdinalIgnoreCase))
                            state.PreexistingCertThumbprints.Add(thumb);
                        continue;
                    }
                    if (CertificateService.InstallPolicyCert(thumb, c.RawBase64, out string err))
                        state.AppliedCertThumbprints.Add(thumb);
                    else
                        failures.Add($"{c.DisplayName}: {err}");
                }
                state.PreexistingCertThumbprints = preexisting.ToList();

                JsonFile.Save(_stateFile, state);
                RefreshGroupPolicy();
                StateChanged?.Invoke();

                if (failures.Count > 0)
                    return (false, "部分证书规则写入失败：" + string.Join("；", failures));
                string msg = $"系统策略已{(existed ? "同步" : "启用")}：路径规则 {state.AppliedRuleIds.Count} 条，证书规则 {state.AppliedCertThumbprints.Count} 条。";
                _log.Write("系统策略", msg);
                return (true, msg + " 新启动的程序将被系统在加载阶段拦截。");
            }
            catch (Exception ex)
            {
                _log.Write("系统策略", "写入系统策略失败：" + ex.Message);
                return (false, "写入系统策略失败：" + ex.Message);
            }
        }

        public (bool ok, string message) Sync() => Enable();

        /// <summary>关闭系统策略层并还原启用前的状态。</summary>
        public (bool ok, string message) Disable()
        {
            if (!File.Exists(_stateFile)) { StateChanged?.Invoke(); return (true, "系统策略未启用。"); }
            if (!IsAdministrator()) return (false, "需要管理员权限才能修改系统策略。");
            try
            {
                SrpState state = JsonFile.Load(_stateFile, () => new SrpState());
                using (RegistryKey? root = Registry.LocalMachine.OpenSubKey(CodeIdentifiersKey, true))
                {
                    if (root != null)
                    {
                        foreach (string id in state.AppliedRuleIds ?? new List<string>()) DeleteRuleKey(root, @"0\Paths\" + id);
                        RestoreDword(root, "DefaultLevel", state.DefaultLevel);
                        RestoreDword(root, "PolicyScope", state.PolicyScope);
                        RestoreDword(root, "TransparentEnabled", state.TransparentEnabled);
                        RestoreDword(root, "AuthenticodeEnabled", state.AuthenticodeEnabled);
                        if (state.ExecutableTypesExisted && state.ExecutableTypes != null)
                            root.SetValue("ExecutableTypes", state.ExecutableTypes, RegistryValueKind.MultiString);
                        else
                            root.DeleteValue("ExecutableTypes", false);
                    }
                }
                foreach (string thumb in state.AppliedCertThumbprints ?? new List<string>())
                    CertificateService.RemovePolicyCert(thumb, out _);

                if (!state.TopKeyExisted) RemoveEmptyKeys();
                try { File.Delete(_stateFile); } catch { }

                RefreshGroupPolicy();
                StateChanged?.Invoke();
                _log.Write("系统策略", "系统策略已解除并恢复为启用前的状态。");
                return (true, "系统策略已解除并恢复原状态。");
            }
            catch (Exception ex)
            {
                _log.Write("系统策略", "解除系统策略失败：" + ex.Message);
                return (false, "解除系统策略失败：" + ex.Message);
            }
        }

        /// <summary>卸载时调用：解除系统策略层。幂等。</summary>
        public void CleanupAll()
        {
            try { if (IsEnabled) Disable(); } catch { }
        }

        private static SrpState CaptureState()
        {
            var s = new SrpState();
            using RegistryKey? k = Registry.LocalMachine.OpenSubKey(CodeIdentifiersKey, false);
            s.TopKeyExisted = k != null;
            if (k == null) return s;
            s.DefaultLevel = GetUInt(k, "DefaultLevel");
            s.PolicyScope = GetUInt(k, "PolicyScope");
            s.TransparentEnabled = GetUInt(k, "TransparentEnabled");
            s.AuthenticodeEnabled = GetUInt(k, "AuthenticodeEnabled");
            if (k.GetValue("ExecutableTypes", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string[] types)
            {
                s.ExecutableTypesExisted = true;
                s.ExecutableTypes = types;
            }
            return s;
        }

        private static uint? GetUInt(RegistryKey key, string name)
        {
            try
            {
                object? v = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (v is int i) return unchecked((uint)i);
                if (v is long l) return unchecked((uint)l);
                return null;
            }
            catch { return null; }
        }

        private static void RestoreDword(RegistryKey root, string name, uint? original)
        {
            if (original is uint u) root.SetValue(name, unchecked((int)u), RegistryValueKind.DWord);
            else root.DeleteValue(name, false);
        }

        private static void DeleteRuleKey(RegistryKey root, string subPath)
        {
            try { root.DeleteSubKeyTree(subPath, false); } catch { }
        }

        private static void RemoveEmptyKeys()
        {
            try
            {
                using RegistryKey? root = Registry.LocalMachine.OpenSubKey(CodeIdentifiersKey, true);
                if (root == null) return;
                foreach (string sub in new[] { @"0\Paths", @"0\Hashes", @"0\UrlZones", @"0\Certificates" })
                {
                    try
                    {
                        using RegistryKey? child = root.OpenSubKey(sub, false);
                        if (child != null && child.SubKeyCount == 0 && child.ValueCount == 0) root.DeleteSubKey(sub, false);
                    }
                    catch { }
                }
                try
                {
                    using RegistryKey? zero = root.OpenSubKey("0", false);
                    if (zero != null && zero.SubKeyCount == 0 && zero.ValueCount == 0) root.DeleteSubKey("0", false);
                }
                catch { }
                if (root.SubKeyCount == 0 && root.ValueCount == 0)
                {
                    root.Close();
                    Registry.LocalMachine.DeleteSubKey(CodeIdentifiersKey, false);
                }
            }
            catch { }
        }

        public void RefreshGroupPolicy()
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "gpupdate.exe",
                    Arguments = "/force",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.Default,
                    StandardErrorEncoding = Encoding.Default
                };
                using var p = Process.Start(psi);
                if (p == null) { _log.Write("系统策略", "无法启动 gpupdate.exe，策略将在下次策略刷新或重启后生效。"); return; }
                string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                if (!p.WaitForExit(60000))
                {
                    try { p.Kill(); } catch { }
                    _log.Write("系统策略", "gpupdate 超时，策略可能需要重启或重新登录后生效。");
                    return;
                }
                if (p.ExitCode != 0)
                    _log.Write("系统策略", $"gpupdate 返回 {p.ExitCode}：{FirstLines(output)}");
                else
                    Thread.Sleep(900); // 给策略缓存一点时间，随后新启动的进程即可命中
            }
            catch (Exception ex)
            {
                _log.Write("系统策略", "刷新组策略时出错：" + ex.Message);
            }
        }

        private static string FirstLines(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return "";
            string[] lines = text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim()).Where(l => l.Length > 0).Take(4).ToArray();
            return string.Join(" / ", lines);
        }
    }
}
