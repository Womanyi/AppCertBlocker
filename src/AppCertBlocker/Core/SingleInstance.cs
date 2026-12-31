using System;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;

namespace AppCertBlocker.Core
{
    /// <summary>单实例：再次启动时唤醒已运行窗口，而不是开第二个。</summary>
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
            }
            catch
            {
                return true; // 极端情况下不阻止启动
            }
            if (!_owns)
            {
                SignalExisting();
                return false;
            }
            _cts = new CancellationTokenSource();
            _server = Task.Run(() => ServeAsync(onActivate, _cts.Token));
            return true;
        }

        private static void SignalExisting()
        {
            try
            {
                using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
                client.Connect(1200);
                client.WriteByte(1);
                client.Flush();
            }
            catch { }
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
