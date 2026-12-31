using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using AppCertBlocker.Models;

namespace AppCertBlocker.Core
{
    /// <summary>黑名单规则的持久化存储（rules.json）。所有修改都会立刻落盘并触发 Changed。</summary>
    public sealed class RuleStore
    {
        private readonly string _path;
        private readonly object _lock = new();
        private readonly RuleDatabase _db;

        public event Action? Changed;

        public RuleStore(string path)
        {
            _path = path;
            _db = JsonFile.Load(path, () => new RuleDatabase());
            _db.AppRules ??= new List<AppRule>();
            _db.CertRules ??= new List<CertRule>();
        }

        public IReadOnlyList<AppRule> SnapshotAppRules()
        {
            lock (_lock) return _db.AppRules.Select(r => Clone(r)).ToList();
        }

        public IReadOnlyList<CertRule> SnapshotCertRules()
        {
            lock (_lock) return _db.CertRules.Select(r => CloneCert(r)).ToList();
        }

        public bool AddAppRule(AppRule rule)
        {
            if (!TryNormalizeAppRule(rule)) return false;
            lock (_lock)
            {
                if (_db.AppRules.Any(r => string.Equals(r.Value, rule.Value, StringComparison.OrdinalIgnoreCase) && r.Kind == rule.Kind)) return false;
                _db.AppRules.Add(rule);
                Persist();
            }
            RaiseChanged();
            return true;
        }

        public bool SetAppRuleEnabled(string id, bool enabled)
        {
            bool ok = false;
            lock (_lock)
            {
                var r = _db.AppRules.FirstOrDefault(x => x.Id == id);
                if (r != null) { r.Enabled = enabled; Persist(); ok = true; }
            }
            if (ok) RaiseChanged();
            return ok;
        }

        public AppRule? RemoveAppRule(string id)
        {
            AppRule? removed = null;
            lock (_lock)
            {
                removed = _db.AppRules.FirstOrDefault(x => x.Id == id);
                if (removed != null) { _db.AppRules.Remove(removed); Persist(); }
            }
            if (removed != null) RaiseChanged();
            return removed;
        }

        public bool AddCertRule(CertRule rule)
        {
            if (rule == null || string.IsNullOrWhiteSpace(rule.Thumbprint) || string.IsNullOrWhiteSpace(rule.RawBase64)) return false;
            rule.Thumbprint = RuleMatcher.CleanHex(rule.Thumbprint).ToUpperInvariant();
            lock (_lock)
            {
                if (_db.CertRules.Any(r => string.Equals(r.Thumbprint, rule.Thumbprint, StringComparison.OrdinalIgnoreCase))) return false;
                _db.CertRules.Add(rule);
                Persist();
            }
            RaiseChanged();
            return true;
        }

        public bool SetCertRuleEnabled(string id, bool enabled)
        {
            bool ok = false;
            lock (_lock)
            {
                var r = _db.CertRules.FirstOrDefault(x => x.Id == id);
                if (r != null) { r.Enabled = enabled; Persist(); ok = true; }
            }
            if (ok) RaiseChanged();
            return ok;
        }

        public bool SetCertRuleUntrustedFlag(string id, bool added)
        {
            bool ok = false;
            lock (_lock)
            {
                var r = _db.CertRules.FirstOrDefault(x => x.Id == id);
                if (r != null) { r.AddedToUntrustedStore = added; Persist(); ok = true; }
            }
            return ok;
        }

        public CertRule? RemoveCertRule(string id)
        {
            CertRule? removed = null;
            lock (_lock)
            {
                removed = _db.CertRules.FirstOrDefault(x => x.Id == id);
                if (removed != null) { _db.CertRules.Remove(removed); Persist(); }
            }
            if (removed != null) RaiseChanged();
            return removed;
        }

        public void ExportTo(string destination)
        {
            lock (_lock) JsonFile.Save(destination, _db);
        }

        /// <summary>原地重新读取规则文件（供后台服务热加载，不更换存储对象）。</summary>
        public void Reload()
        {
            RuleDatabase fresh = JsonFile.Load(_path, () => new RuleDatabase());
            fresh.AppRules ??= new List<AppRule>();
            fresh.CertRules ??= new List<CertRule>();
            lock (_lock)
            {
                _db.AppRules.Clear();
                _db.AppRules.AddRange(fresh.AppRules);
                _db.CertRules.Clear();
                _db.CertRules.AddRange(fresh.CertRules);
            }
            RaiseChanged();
        }

        /// <summary>从导出的 JSON 合并规则（按值去重，跳过非法/受保护的条目）。</summary>
        public (int addedApps, int addedCerts, int skipped) ImportFrom(string source)
        {
            RuleDatabase imported = JsonFile.Load(source, () => new RuleDatabase());
            imported.AppRules ??= new List<AppRule>();
            imported.CertRules ??= new List<CertRule>();
            int addedApps = 0, addedCerts = 0, skipped = 0;
            string appDir = AppDomain.CurrentDomain.BaseDirectory;
            lock (_lock)
            {
                foreach (var raw in imported.AppRules)
                {
                    var rule = Clone(raw);
                    rule.Id = "{" + Guid.NewGuid().ToString().ToUpperInvariant() + "}";
                    if (!TryNormalizeAppRule(rule)) { skipped++; continue; }
                    // 导入时重新做一次受保护检查（数据文件里的路径可能来自别的机器）
                    if (rule.Kind == RuleKind.Path && ProtectedProcesses.IsProtectedTarget(rule.Value, appDir)) { skipped++; continue; }
                    if (_db.AppRules.Any(r => r.Kind == rule.Kind && string.Equals(r.Value, rule.Value, StringComparison.OrdinalIgnoreCase))) { skipped++; continue; }
                    _db.AppRules.Add(rule);
                    addedApps++;
                }
                foreach (var raw in imported.CertRules)
                {
                    var rule = CloneCert(raw);
                    rule.Thumbprint = RuleMatcher.CleanHex(rule.Thumbprint).ToUpperInvariant();
                    rule.Id = Guid.NewGuid().ToString("N");
                    rule.AddedToUntrustedStore = false;
                    try
                    {
                        byte[] der = Convert.FromBase64String(rule.RawBase64);
                        using var cert = new X509Certificate2(der);
                        if (!string.Equals(RuleMatcher.CleanHex(cert.Thumbprint), rule.Thumbprint, StringComparison.OrdinalIgnoreCase)) { skipped++; continue; }
                        if (string.IsNullOrEmpty(rule.Subject)) rule.Subject = cert.Subject;
                        if (string.IsNullOrEmpty(rule.Issuer)) rule.Issuer = cert.Issuer;
                    }
                    catch { skipped++; continue; }
                    if (_db.CertRules.Any(r => string.Equals(r.Thumbprint, rule.Thumbprint, StringComparison.OrdinalIgnoreCase))) { skipped++; continue; }
                    _db.CertRules.Add(rule);
                    addedCerts++;
                }
                if (addedApps + addedCerts > 0) Persist();
            }
            if (addedApps + addedCerts > 0) RaiseChanged();
            return (addedApps, addedCerts, skipped);
        }

        /// <summary>校验并规范化一条应用规则（路径规则改写成绝对路径）。</summary>
        public static bool TryNormalizeAppRule(AppRule rule)
        {
            if (rule == null || string.IsNullOrWhiteSpace(rule.Value)) return false;
            string appDir = AppDomain.CurrentDomain.BaseDirectory;
            switch (rule.Kind)
            {
                case RuleKind.Path:
                {
                    string raw = rule.Value.Trim().Trim('"');
                    if (raw.IndexOf('*') >= 0 || raw.IndexOf('?') >= 0) return false;
                    if (!Compat.IsFullyQualifiedPath(raw)) return false;
                    bool directory = raw.EndsWith("\\") || raw.EndsWith("/");
                    string normalized = RuleMatcher.NormalizePath(raw);
                    if (normalized.Length == 0) return false;
                    rule.Value = directory && normalized.Length > 3 ? normalized + "\\" : normalized;
                    if (ProtectedProcesses.IsProtectedTarget(rule.Value, appDir)) return false;
                    break;
                }
                case RuleKind.FileName:
                {
                    string name = rule.Value.Trim().Trim('"');
                    if (name.Length == 0 || name.IndexOf('\\') >= 0 || name.IndexOf('/') >= 0 || name.IndexOf('*') >= 0 || name.IndexOf('?') >= 0) return false;
                    rule.Value = name;
                    break;
                }
                case RuleKind.Sha256:
                {
                    string hex = RuleMatcher.CleanHex(rule.Value);
                    if (hex.Length != 64) return false;
                    rule.Value = hex.ToUpperInvariant();
                    break;
                }
                default:
                    return false;
            }
            if (string.IsNullOrWhiteSpace(rule.DisplayName)) rule.DisplayName = Path.GetFileName(rule.Value);
            if (string.IsNullOrWhiteSpace(rule.Id) || !rule.Id.StartsWith("{") || !rule.Id.EndsWith("}"))
                rule.Id = "{" + Guid.NewGuid().ToString().ToUpperInvariant() + "}";
            return true;
        }

        private void Persist() => JsonFile.Save(_path, _db);
        private void RaiseChanged() { try { Changed?.Invoke(); } catch { } }

        private static AppRule Clone(AppRule r) => new AppRule
        {
            Id = r.Id, Kind = r.Kind, Value = r.Value, DisplayName = r.DisplayName, Publisher = r.Publisher,
            SourceFile = r.SourceFile, Enabled = r.Enabled, CreatedAt = r.CreatedAt
        };

        private static CertRule CloneCert(CertRule r) => new CertRule
        {
            Id = r.Id, Thumbprint = r.Thumbprint, Sha256 = r.Sha256, Subject = r.Subject, Issuer = r.Issuer,
            SerialNumber = r.SerialNumber, NotBefore = r.NotBefore, NotAfter = r.NotAfter, RawBase64 = r.RawBase64,
            DisplayName = r.DisplayName, Enabled = r.Enabled, AddedToUntrustedStore = r.AddedToUntrustedStore, CreatedAt = r.CreatedAt
        };
    }
}
