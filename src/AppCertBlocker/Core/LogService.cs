using System;
using System.Collections.Generic;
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
    }
}
