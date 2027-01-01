using System.Windows;
using System.IO;
using System.Threading;

namespace YinSi;

public partial class App : Application
{
    Mutex? guard;
    EventWaitHandle? reveal;
    RegisteredWaitHandle? registered;
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        bool qa=e.Args.Contains("--self-test");
        if(!qa)
        {
            guard=new Mutex(true,@"Local\YinSiCommunity.Client.1",out bool first);
            reveal=new EventWaitHandle(false,EventResetMode.AutoReset,@"Local\YinSiCommunity.Client.Show.1");
            if(!first) { reveal.Set();Shutdown();return; }
        }
        try
        {
            var window=new MainWindow(qa,e.Args.Contains("--tray"));
            MainWindow=window;
            if(reveal!=null)
                registered=ThreadPool.RegisterWaitForSingleObject(reveal,(_,_)=>Dispatcher.InvokeAsync(window.ShowApp),null,-1,false);
            window.Show();
        }
        catch(Exception ex)
        {
            if(qa)File.WriteAllText("ui-failure.txt",ex.GetType().Name+" / "+ex.InnerException?.GetType().Name);
            else MessageBox.Show("启动失败。请从原来的 Windows 账号打开，确认本地应用数据目录可以写入。","隐私");
            Shutdown(2);
        }
    }
    protected override void OnExit(ExitEventArgs e){registered?.Unregister(null);reveal?.Dispose();guard?.Dispose();base.OnExit(e);}
}
