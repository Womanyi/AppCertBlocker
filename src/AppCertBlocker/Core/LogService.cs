using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.IO;
using AppCertBlocker.Models;

namespace AppCertBlocker.Core
{
    /// <summary>日志：内存中保留最近 500 条，同时按天写入 %ProgramData%\AppCertBlocker\logs\app-yyyyMMdd.log。</summary>
    public sealed class LogService
    {
        private const int MaxEntries = 500;
        private readonly string _dir;
        private readonly object _lock = new();
        private readonly List<LogEntry> _entries = new();
        private long _version;

        public event Action? Changed;

        public LogService(string logDirectory)
        {
            _dir = logDirectory;
            try { Directory.CreateDirectory(_dir); } catch { }
        }

        public long Version => System.Threading.Interlocked.Read(ref _version);

        public void Write(string category, string message)
        {
            var entry = new LogEntry { Time = DateTime.Now, Category = category, Message = message };
            lock (_lock)
            {
                _entries.Add(entry);
                if (_entries.Count > MaxEntries) _entries.RemoveRange(0, _entries.Count - MaxEntries);
                try
                {
                    Directory.CreateDirectory(_dir);
                    string file = Path.Combine(_dir, $"app-{DateTime.Now:yyyyMMdd}.log");
                    File.AppendAllText(file, entry.LineText + Environment.NewLine, new System.Text.UTF8Encoding(false));
                }
                catch { }
            }
            System.Threading.Interlocked.Increment(ref _version);
            try { Changed?.Invoke(); } catch { }
        }

        public IReadOnlyList<LogEntry> Snapshot()
        {
            lock (_lock) return _entries.ToArray();
        }

        public void Clear()
        {
            lock (_lock) _entries.Clear();
            System.Threading.Interlocked.Increment(ref _version);
            try { Changed?.Invoke(); } catch { }
        }

        private static readonly Regex LineRegex = new Regex(
            @"^\[(?<t>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[(?<c>[^\]]*)\] (?<m>.*)$",
            RegexOptions.Compiled);

        /// <summary>日志目录的轻量指纹（最新写入时间 + 总大小 + 文件数），用于让界面只在日志变化时才重新读取文件。</summary>
        public long FileSignature()
        {
            try
            {
                if (!Directory.Exists(_dir)) return 0;
                long sig = 0;
                var files = Directory.GetFiles(_dir, "app-*.log");
                sig ^= files.Length;
                foreach (string f in files)
                {
                    var fi = new FileInfo(f);
                    sig ^= fi.LastWriteTimeUtc.Ticks + (fi.Length << 1);
                }
                return sig;
            }
            catch { return 0; }
        }

        /// <summary>
        /// 从磁盘日志文件读取最近的记录（最新在前）。后台服务与界面写的是同一批文件，
        /// 因此日志页可以看到服务拦截记录。
        /// </summary>
        public IReadOnlyList<LogEntry> ReadRecentFromFiles(int maxEntries)
        {
            var list = new List<LogEntry>(maxEntries);
            try
            {
                if (!Directory.Exists(_dir)) return list;
                var files = Directory.GetFiles(_dir, "app-*.log")
                    .OrderByDescending(f => Path.GetFileName(f), StringComparer.OrdinalIgnoreCase)
                    .Take(14);
                foreach (string file in files)
                {
                    if (list.Count >= maxEntries) break;
                    string[] lines;
                    try { lines = File.ReadAllLines(file, Encoding.UTF8); }
                    catch { continue; }
                    for (int i = lines.Length - 1; i >= 0 && list.Count < maxEntries; i--)
                    {
                        Match m = LineRegex.Match(lines[i]);
                        if (!m.Success) continue;
                        if (!DateTime.TryParseExact(m.Groups["t"].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime t))
                            continue;
                        list.Add(new LogEntry { Time = t, Category = m.Groups["c"].Value, Message = m.Groups["m"].Value });
                    }
                }
            }
            catch { }
            return list;
        }
    }
}
