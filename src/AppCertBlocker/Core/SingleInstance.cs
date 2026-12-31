using System;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;

namespace AppCertBlocker.Core
{
    /// <summary>
    /// 单实例：再次启动时通过命名管道唤醒已运行的主窗口，而不是开第二个。
    /// 同时用互斥体做快速判断；若互斥体存在但没有任何实例在监听（残留句柄），则继续作为监听实例启动。
    /// </summary>
    public sealed class SingleInstance : IDisposable
    {
        private const string MutexName = "Global\\AppCertBlocker.SingleInstance";
        private const string PipeName = "AppCertBlocker.Show";

        private Mutex? _mutex;
        private bool _owns;
        private CancellationTokenSource? _cts;
        private Task? _server;

        public bool TryAcquire(Action onActivate)
        {
            try
            {
                _mutex = new Mutex(true, MutexName, out bool createdNew);
                _owns = createdNew;
                if (!createdNew)
                {
                    // 有同名互斥体：可能是另一个真实实例，也可能只是残留句柄。
                    if (SignalExisting()) return false; // 有实例在监听 → 唤醒它并退出
                    _owns = false;                     // 没有实例在监听 → 忽略残留互斥体
                }
            }
            catch
            {
                // 极端情况下不因互斥体错误阻止启动
            }
            _cts = new CancellationTokenSource();
            _server = Task.Run(() => ServeAsync(onActivate, _cts.Token));
            return true;
        }

        private static bool SignalExisting()
        {
            try
            {
                using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
                client.Connect(500);
                client.WriteByte(1);
                client.Flush();
                return true;
            }
            catch { return false; }
        }

        private static async Task ServeAsync(Action onActivate, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    using var server = new NamedPipeServerStream(PipeName, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                    await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    int b = server.ReadByte();
                    if (b >= 0) onActivate?.Invoke();
                }
                catch (OperationCanceledException) { break; }
                catch
                {
                    try { await Task.Delay(300, ct).ConfigureAwait(false); } catch { break; }
                }
            }
        }

        public void Dispose()
        {
            try { _cts?.Cancel(); } catch { }
            try { _server?.Wait(600); } catch { }
            if (_owns)
            {
                try { _mutex?.ReleaseMutex(); } catch { }
            }
            try { _mutex?.Dispose(); } catch { }
        }
    }
}
