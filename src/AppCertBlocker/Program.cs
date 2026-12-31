using System;
using System.Linq;
using System.ServiceProcess;
using AppCertBlocker.Core;

namespace AppCertBlocker
{
    /// <summary>
    /// 真正的进程入口（替代 WPF 自动生成的 Main）：
    ///   · 由服务控制管理器带 --service 启动时，进入 Windows 服务模式后台守护；
    ///   · 其余情况启动 WPF 配置界面。
    /// </summary>
    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if (args != null && args.Any(a => string.Equals(a, "--service", StringComparison.OrdinalIgnoreCase)))
            {
                try
                {
                    ServiceBase.Run(new GuardWindowsService());
                    return 0;
                }
                catch (Exception ex)
                {
                    try
                    {
                        System.IO.Directory.CreateDirectory(Core.AppPaths.LogsDir);
                        System.IO.File.AppendAllText(System.IO.Path.Combine(Core.AppPaths.LogsDir, "service-error.log"),
                            DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " 启动服务宿主失败：" + ex + Environment.NewLine,
                            new System.Text.UTF8Encoding(false));
                    }
                    catch { }
                    return 1;
                }
            }

            if (args != null && args.Any(a => string.Equals(a, "--watchdog", StringComparison.OrdinalIgnoreCase)))
            {
                try
                {
                    ServiceBase.Run(new WatchdogWindowsService());
                    return 0;
                }
                catch (Exception ex)
                {
                    try
                    {
                        System.IO.Directory.CreateDirectory(Core.AppPaths.LogsDir);
                        System.IO.File.AppendAllText(System.IO.Path.Combine(Core.AppPaths.LogsDir, "service-error.log"),
                            DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " 启动看门狗服务宿主失败：" + ex + Environment.NewLine,
                            new System.Text.UTF8Encoding(false));
                    }
                    catch { }
                    return 1;
                }
            }

            var app = new App();
            app.InitializeComponent();
            return app.Run();
        }
    }
}
