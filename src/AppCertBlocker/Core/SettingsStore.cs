using System;
using System.IO;
using AppCertBlocker.Models;

namespace AppCertBlocker.Core
{
    public sealed class SettingsStore
    {
        private readonly string _path;
        private readonly object _lock = new();
        public AppSettings Current { get; private set; }
        public event Action? Changed;

        public SettingsStore(string path)
        {
            _path = path;
            Current = JsonFile.Load(path, () => new AppSettings());
        }

        public void Update(Action<AppSettings> mutate)
        {
            lock (_lock)
            {
                mutate(Current);
                JsonFile.Save(_path, Current);
            }
            try { Changed?.Invoke(); } catch { }
        }

        public void Save()
        {
            lock (_lock) JsonFile.Save(_path, Current);
        }

        /// <summary>原地重新读取设置文件（供后台服务热加载）。</summary>
        public void Reload()
        {
            lock (_lock) Current = JsonFile.Load(_path, () => new AppSettings());
            try { Changed?.Invoke(); } catch { }
        }
    }
}
