using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AppCertBlocker.Models;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// 守护层：周期扫描新出现的进程，命中黑名单规则时结束它（或仅记录）。
    /// 只处理当前可读取到映像路径的进程；系统关键进程、Windows 目录和本软件目录内的进程永不处理。
    /// </summary>
    public sealed class ProcessGuard : IDisposable
    {
        private readonly RuleStore _rules;
        private readonly SettingsStore _settings;
        private readonly LogService _log;
        private readonly string _appDir;
        private readonly int _selfPid = Process.GetCurrentProcess().Id;
        private readonly FileProbeCache _probe = new();
        private readonly object _scanLock = new();
        private readonly HashSet<(int, long)> _seen = new();
        private CancellationTokenSource? _cts;
        private Task? _loop;

        public event Action? StateChanged;

        public ProcessGuard(RuleStore rules, SettingsStore settings, LogService log, string appDir)
        {
            _rules = rules;
            _settings = settings;
            _log = log;
            _appDir = appDir;
        }

        public bool Running => _loop != null && !_loop.IsCompleted;

        public void Start()
        {
            if (Running) return;
            _cts = new CancellationTokenSource();
            _loop = Task.Run(() => RunAsync(_cts.Token));
            _log.Write("守护", "应用保护引擎已启动。");
            try { StateChanged?.Invoke(); } catch { }
        }

        public void Stop()
        {
            bool wasRunning = Running;
            try { _cts?.Cancel(); } catch { }
            try { _loop?.Wait(2000); } catch { }
            _loop = null;
            _cts = null;
            if (wasRunning) _log.Write("守护", "应用保护引擎已停止。");
            try { StateChanged?.Invoke(); } catch { }
        }

        private async Task RunAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try { ScanOnce(); }
                catch (Exception ex) { _log.Write("守护", "扫描时出错：" + ex.Message); }
                try { await Task.Delay(600, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        /// <summary>清空已见进程表并立刻重新扫描（新规则生效后调用）。</summary>
        public void RescanAll()
        {
            lock (_scanLock) _seen.Clear();
            ScanOnce();
        }

        public void ScanOnce()
        {
            lock (_scanLock)
            {
                if (!_settings.Current.GuardEnabled) return;
                var appRules = _rules.SnapshotAppRules().Where(r => r.Enabled).ToList();
                var certRules = _rules.SnapshotCertRules().Where(r => r.Enabled).ToList();
                if (appRules.Count == 0 && certRules.Count == 0)
                {
                    // 即使没有规则也把当前进程记为「已见」，这样新增第一条规则时只影响之后启动的进程；
                    // 需要结束已运行进程时由 UI 写入触发文件，服务调用 RescanAll 清空已见表。
                    var currentOnly = new HashSet<(int, long)>();
                    foreach (var p0 in NativeMethods.EnumerateProcesses()) currentOnly.Add((p0.Pid, p0.CreationFileTime));
                    _seen.IntersectWith(currentOnly);
                    foreach (var k in currentOnly) _seen.Add(k);
                    return;
                }

                List<NativeMethods.ProcessSnapshot> procs = NativeMethods.EnumerateProcesses();
                var current = new HashSet<(int, long)>();
                foreach (var p in procs) current.Add((p.Pid, p.CreationFileTime));
                if (_seen.Count > current.Count) _seen.IntersectWith(current);

                bool kill = _settings.Current.KillOnDetect;
                foreach (var p in procs)
                {
                    var key = (p.Pid, p.CreationFileTime);
                    if (!_seen.Add(key)) continue;
                    if (p.Pid == _selfPid) continue;
                    string file = p.Path;
                    string name = Path.GetFileName(file);
                    if (ProtectedProcesses.IsProtectedProcessName(name)) continue;
                    if (ProtectedProcesses.IsShieldedProcessPath(file, _appDir)) continue;

                    string? reason = MatchAppRules(appRules, file);
                    if (reason == null && certRules.Count > 0)
                    {
                        string? thumb = _probe.GetSignerThumbprint(file);
                        if (thumb != null)
                        {
                            CertRule? hit = certRules.FirstOrDefault(c => RuleMatcher.MatchThumbprint(c.Thumbprint, thumb));
                            if (hit != null) reason = $"证书黑名单「{hit.DisplayName}」";
                        }
                    }
                    if (reason == null) continue;

                    if (kill)
                    {
                        try
                        {
                            using var proc = Process.GetProcessById(p.Pid);
                            if (!proc.HasExited)
                            {
                                proc.Kill();
                                _log.Write("拦截", $"已结束被拉黑的进程 {name} (PID {p.Pid})，命中：{reason}；路径：{file}");
                            }
                        }
                        catch (Exception ex)
                        {
                            _log.Write("拦截", $"发现被拉黑进程 {name} (PID {p.Pid})，命中：{reason}，但结束失败：{ex.Message}；路径：{file}");
                        }
                    }
                    else
                    {
                        _log.Write("拦截", $"发现被拉黑进程 {name} (PID {p.Pid})，命中：{reason}（仅记录，未结束）；路径：{file}");
                    }
                }
            }
        }

        private string? MatchAppRules(List<AppRule> appRules, string file)
        {
            foreach (AppRule r in appRules)
            {
                bool hit;
                switch (r.Kind)
                {
                    case RuleKind.Path:
                        hit = RuleMatcher.MatchPath(r.Value, file);
                        break;
                    case RuleKind.FileName:
                        hit = RuleMatcher.MatchFileName(r.Value, file);
                        break;
                    case RuleKind.Sha256:
                        hit = RuleMatcher.MatchSha256(r.Value, _probe.GetSha256(file));
                        break;
                    default:
                        hit = false;
                        break;
                }
                if (hit) return $"{r.KindText}「{r.DisplayName}」";
            }
            return null;
        }

        public void Dispose()
        {
            try { _cts?.Cancel(); } catch { }
            try { _loop?.Wait(1500); } catch { }
        }
    }

    /// <summary>按文件路径缓存 SHA256 与签名者指纹，文件时间/大小变化时重新计算。</summary>
    internal sealed class FileProbeCache
    {
        private readonly object _lock = new();
        private readonly Dictionary<string, Entry> _cache = new(StringComparer.OrdinalIgnoreCase);

        private sealed class Entry
        {
            public DateTime LastWriteUtc;
            public long Length;
            public string? Sha256;
            public string? Thumbprint;
        }

        public string? GetSha256(string path)
        {
            Entry? e = Touch(path);
            if (e == null) return null;
            if (e.Sha256 == null) e.Sha256 = ProgramProbe.ComputeSha256(path);
            return e.Sha256;
        }

        public string? GetSignerThumbprint(string path)
        {
            Entry? e = Touch(path);
            if (e == null) return null;
            if (e.Thumbprint == null) e.Thumbprint = ProgramProbe.GetSignerThumbprint(path) ?? "";
            return e.Thumbprint.Length == 0 ? null : e.Thumbprint;
        }

        private Entry? Touch(string path)
        {
            DateTime mtime;
            long len;
            try
            {
                var fi = new FileInfo(path);
                if (!fi.Exists) return null;
                mtime = fi.LastWriteTimeUtc;
                len = fi.Length;
            }
            catch { return null; }

            lock (_lock)
            {
                if (_cache.TryGetValue(path, out Entry? e) && e.LastWriteUtc == mtime && e.Length == len) return e;
                if (_cache.Count > 3000) _cache.Clear();
                e = new Entry { LastWriteUtc = mtime, Length = len };
                _cache[path] = e;
                return e;
            }
        }
    }
}
