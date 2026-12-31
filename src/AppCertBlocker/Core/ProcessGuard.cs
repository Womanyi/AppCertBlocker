using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using AppCertBlocker.Models;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// 守护层：周期扫描新出现的进程，命中黑名单规则时结束它（或仅记录）。
    /// 只处理当前可读取到映像路径的进程；系统关键进程、Windows 目录和本软件目录内的进程永不处理。
    ///
    /// CPU 优化（v1.0.5）：
    ///   · 没有任何启用规则时：不枚举、不打开任何进程，仅每 2.5 秒醒来一次检查是否有规则；
    ///   · 有规则时：每轮只调用一次 EnumProcesses 列 PID，只为「新 PID」打开进程并读取映像路径 / 创建时间，
    ///     已见过的 PID 直接跳过（用 PID→创建时间表记录，并每分钟做一次轻量校验防止 PID 复用漏网）；
    ///   · SHA256 / 签名者证书提取只在新进程真正需要时进行，并按路径 + 修改时间缓存；
    ///   · 规则变化通过 Poke() 立即唤醒，无规则→有规则时先为当前进程建立基线（不误杀已运行进程）。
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
        private readonly Dictionary<int, long> _known = new(); // pid -> creation file time（0 表示无法读取信息，仅按 PID 记住）
        private readonly AutoResetEvent _wake = new(false);
        private CancellationTokenSource? _cts;
        private Task? _loop;
        private int _verifyCounter;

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
            _loop = Task.Run(() => RunLoop(_cts.Token));
            _log.Write("守护", "应用保护引擎已启动。");
            try { StateChanged?.Invoke(); } catch { }
        }

        public void Stop()
        {
            bool wasRunning = Running;
            try { _cts?.Cancel(); } catch { }
            try { _wake.Set(); } catch { }
            try { _loop?.Wait(3000); } catch { }
            _loop = null;
            _cts = null;
            if (wasRunning) _log.Write("守护", "应用保护引擎已停止。");
            try { StateChanged?.Invoke(); } catch { }
        }

        /// <summary>唤醒扫描循环立即工作（规则或设置变化时由宿主调用）。</summary>
        public void Poke()
        {
            try { _wake.Set(); } catch { }
        }

        private void RunLoop(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                bool active = false;
                try { active = ScanOnce(); }
                catch (Exception ex) { _log.Write("守护", "扫描时出错：" + ex.Message); }
                // 有规则：约 0.6 秒检查一次新进程；无规则：休眠 2.5 秒（不做任何进程枚举）
                try { _wake.WaitOne(active ? 600 : 2500); } catch { }
            }
        }

        /// <summary>清空已见进程表并立刻重新扫描（"添加规则后立即结束正在运行的匹配进程"触发）。</summary>
        public void RescanAll()
        {
            lock (_scanLock) _known.Clear();
            _wake.Set();
            ScanOnce();
        }

        /// <summary>
        /// 把当前所有进程记为「已见」（不匹配、不结束）。
        /// 用于「无规则 → 有规则」切换时建立基线，保证新规则只影响之后启动的进程。
        /// </summary>
        public void MarkCurrentProcessesSeen()
        {
            lock (_scanLock)
            {
                int[] pids = NativeMethods.EnumProcessIds();
                var current = new HashSet<int>(pids);
                PruneMissing(current);
                foreach (int pid in pids)
                {
                    if (pid <= 0 || _known.ContainsKey(pid)) continue;
                    if (pid == _selfPid) { _known[pid] = 0; continue; }
                    _known[pid] = NativeMethods.TryGetProcessInfo(pid, out _, out long creation) ? creation : 0;
                }
            }
        }

        private void PruneMissing(HashSet<int> current)
        {
            if (_known.Count == 0) return;
            List<int>? dead = null;
            foreach (int pid in _known.Keys)
            {
                if (!current.Contains(pid)) { (dead ??= new List<int>()).Add(pid); }
            }
            if (dead != null) foreach (int pid in dead) _known.Remove(pid);
        }

        /// <summary>一次扫描。返回当前是否有启用的规则（用于决定下一次休眠时长）。</summary>
        public bool ScanOnce()
        {
            lock (_scanLock)
            {
                if (!_settings.Current.GuardEnabled) return false;
                List<AppRule> appRules = _rules.SnapshotAppRules().Where(r => r.Enabled).ToList();
                List<CertRule> certRules = _rules.SnapshotCertRules().Where(r => r.Enabled).ToList();
                if (appRules.Count == 0 && certRules.Count == 0) return false; // 无规则：完全不做进程枚举

                int[] pids = NativeMethods.EnumProcessIds();
                var current = new HashSet<int>(pids);
                PruneMissing(current);

                // 每约 1 分钟轻量校验一次已见 PID 的创建时间，防止极端情况下 PID 复用导致漏检
                if (++_verifyCounter >= 100)
                {
                    _verifyCounter = 0;
                    List<int>? stale = null;
                    foreach (var kv in _known)
                    {
                        if (kv.Value == 0) continue;
                        if (!NativeMethods.TryGetProcessInfo(kv.Key, out _, out long creation) || creation != kv.Value)
                            (stale ??= new List<int>()).Add(kv.Key);
                    }
                    if (stale != null) foreach (int pid in stale) _known.Remove(pid);
                }

                bool kill = _settings.Current.KillOnDetect;
                foreach (int pid in pids)
                {
                    if (pid <= 0 || _known.ContainsKey(pid)) continue; // 已见 PID：直接跳过，不打开进程

                    if (pid == _selfPid) { _known[pid] = 0; continue; }
                    if (!NativeMethods.TryGetProcessInfo(pid, out string path, out long creation))
                    {
                        _known[pid] = 0; // 无法读取（权限/正在退出）：按 PID 记住，避免每轮重复尝试
                        continue;
                    }
                    _known[pid] = creation;

                    string name = Path.GetFileName(path);
                    if (ProtectedProcesses.IsProtectedProcessName(name)) continue;
                    if (ProtectedProcesses.IsShieldedProcessPath(path, _appDir)) continue;

                    string? reason = MatchAppRules(appRules, path);
                    if (reason == null && certRules.Count > 0)
                    {
                        string? thumb = _probe.GetSignerThumbprint(path);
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
                            using var proc = Process.GetProcessById(pid);
                            if (!proc.HasExited)
                            {
                                proc.Kill();
                                _log.Write("拦截", $"已结束被拉黑的进程 {name} (PID {pid})，命中：{reason}；路径：{path}");
                            }
                        }
                        catch (Exception ex)
                        {
                            _log.Write("拦截", $"发现被拉黑进程 {name} (PID {pid})，命中：{reason}，但结束失败：{ex.Message}；路径：{path}");
                        }
                    }
                    else
                    {
                        _log.Write("拦截", $"发现被拉黑进程 {name} (PID {pid})，命中：{reason}（仅记录，未结束）；路径：{path}");
                    }
                }
                return true;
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
            try { _wake.Set(); } catch { }
            try { _loop?.Wait(2000); } catch { }
            try { _wake.Dispose(); } catch { }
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
