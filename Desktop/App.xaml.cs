using System.Windows;
using System.IO;
using System.Threading;

namespace YinSi;

public partial class App : Application
{
    Mutex? guard;
    EventWaitHandle? reveal;
    RegisteredWaitHandle? registered;
    TrayHost? host;
#if TRAY_TEST
    const string Instance=@"Local\YinSi.TrayProbe";
#else
    const string Instance=@"Local\YinSiCommunity.Client";
#endif

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        bool qa=e.Args.Contains("--self-test"), silent=e.Args.Contains("--tray")&&!qa;
        ShutdownMode=ShutdownMode.OnExplicitShutdown;
        try
        {
            if(qa)
            {
                MainWindow=new MainWindow(null);
                MainWindow.Show();
                return;
            }
            guard=new Mutex(true,Instance+".1",out bool first);
            reveal=new EventWaitHandle(false,EventResetMode.AutoReset,Instance+".Show.1");
            if(!first)
            {
                if(!silent)reveal.Set();
                Shutdown();
                return;
            }

#if TRAY_TEST
            if(!silent || e.Args.Contains("--probe-child")){Shutdown(4);return;}
#endif
            host=new TrayHost();
            registered=ThreadPool.RegisterWaitForSingleObject(reveal,(_,_)=>{
                if(!Dispatcher.HasShutdownStarted)Dispatcher.InvokeAsync(()=>host?.Open());
            },null,-1,false);
            if(silent)host.StartMonitoring();
            else host.Open();
#if TRAY_TEST
            RunTrayProbe(host);
#endif
        }
        catch(Exception ex)
        {
            if(qa)File.WriteAllText("ui-failure.txt",ex.GetType().Name+" / "+ex.InnerException?.GetType().Name);
            else if(!silent)MessageBox.Show("启动失败。请从原来的 Windows 账号打开，确认本地应用数据目录可以写入。","隐私");
            Shutdown(2);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        registered?.Unregister(null);
        host?.Dispose();
        host=null;
        reveal?.Dispose();
        guard?.Dispose();
        base.OnExit(e);
    }
}
