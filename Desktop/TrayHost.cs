using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Threading;
using Forms=System.Windows.Forms;

namespace YinSi;

// Own the notification icon for the process lifetime. No WPF Window exists
// on the login path. The first explicit open transfers monitoring to the panel.
internal sealed class TrayHost : IDisposable
{
    readonly Forms.NotifyIcon tray;
    readonly System.Drawing.Icon icon;
    readonly Dispatcher dispatcher=Dispatcher.CurrentDispatcher;
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(1)};
    readonly CancellationTokenSource stop=new();
    MainWindow? panel;
    Resolver? monitor;
#if TRAY_TEST
    internal bool SimulateOffline;
    internal string TrayText=>tray.Text;
    internal void SignalNetworkChange()=>NetworkChanged(null,EventArgs.Empty);
    bool HasNetwork=>!SimulateOffline && NetworkInterface.GetIsNetworkAvailable();
#else
    static bool HasNetwork=>NetworkInterface.GetIsNetworkAvailable();
#endif
    bool watching,checking,disposed,autoStart,authorizing;
    int pending,seconds,generation;
    long previous=-1,alertAt=-1000;
    internal Options Options {get;}
    internal Stopwatch Clock {get;}=Stopwatch.StartNew();
    internal ProbeHistory History {get;private set;}=new();
    internal Snapshot? Baseline {get;private set;}
    internal long Traffic {get;private set;}

    internal TrayHost()
    {
#if TRAY_TEST
        Options=new Options{Notify=false};
#else
        try{Options=Options.Load();}catch{Options=new Options();}
#endif
        autoStart=Options.EnableAtStart;
        using var resource=Application.GetResourceStream(new Uri("pack://application:,,,/shield.ico")).Stream;
        icon=new System.Drawing.Icon(resource,32,32);
        tray=new Forms.NotifyIcon{Icon=icon,Text="隐私 · 全局 DNS 保护"};
        var menu=new Forms.ContextMenuStrip();
        menu.Items.Add("打开面板",null,(_,_)=>Open());
        menu.Items.Add("网站隐私检测",null,(_,_)=>Open()?.OpenSite());
        menu.Items.Add("重新检测",null,async (_,_)=>{if(Open() is {} w)await w.Recheck();});
        menu.Items.Add("恢复原网络",null,async (_,_)=>{if(Open() is {} w)await w.Restore();});
        menu.Items.Add("退出面板（保留网络设置）",null,(_,_)=>Exit());
        tray.ContextMenuStrip=menu;
        tray.MouseClick+=(_,e)=>{if(e.Button==Forms.MouseButtons.Left)Open();};
        tray.BalloonTipClicked+=(_,_)=>Open();
        tray.Visible=true;
    }

    internal void Status(string text)
    {
        if(!disposed)tray.Text="隐私 · "+text;
    }
    internal void Alert(string message)
    {
        if(disposed || !Options.Notify || Clock.Elapsed.TotalSeconds-alertAt<30)return;
        alertAt=(long)Clock.Elapsed.TotalSeconds;
        tray.ShowBalloonTip(6500,"隐私 · 连接提醒",message,Forms.ToolTipIcon.Warning);
    }
    internal bool TakeAutoStart()
    {
        if(!autoStart)return false;
        autoStart=false;
        return true;
    }

    internal MainWindow? Open()
    {
        if(disposed || dispatcher.HasShutdownStarted || authorizing)return null;
        if(panel==null)
        {
            var window=new MainWindow(this);
#if TRAY_TEST
            window.ShowActivated=false;
            window.ShowInTaskbar=false;
            window.Opacity=0;
#endif
            StopMonitoring();
            panel=window;
            Application.Current.MainWindow=window;
            window.Closed+=(_,_)=>{if(!dispatcher.HasShutdownStarted)Application.Current?.Shutdown();};
        }
        panel.ShowApp();
        return panel;
    }

    internal void Exit()
    {
        if(disposed || authorizing)return;
        if(panel==null)Application.Current.Shutdown();
        else panel.ExitPanel();
    }

    internal void StartMonitoring()
    {
        watching=true;
        Status("正在等待网络");
        previous=NetworkStatus.BytesTransferred();
        NetworkChange.NetworkAddressChanged+=NetworkChanged;
        NetworkChange.NetworkAvailabilityChanged+=NetworkChanged;
        timer.Tick+=Tick;
        timer.Start();
        pending=1;
    }
    void NetworkChanged(object? sender,EventArgs e)
    {
        dispatcher.InvokeAsync(()=>
        {
            if(!watching)return;
            generation++;
            History=new();
            monitor?.Dispose();
            monitor=null;
            previous=-1;
            pending=2;
        });
    }
    void Tick(object? sender,EventArgs e)
    {
        if(!watching)return;
        var now=NetworkStatus.BytesTransferred();
        if(previous>=0 && now>previous)Traffic+=now-previous;
        previous=now;
        ++seconds;
        if(checking)return;
        if(pending>0){if(--pending>0)return;}
        else if(seconds%60!=0)return;
        _=CheckAsync();
    }

    // At login Wi-Fi and the system service can still be starting. Retry in
    // place and never use a window or a shell to display startup failures.
    async Task CheckAsync()
    {
        checking=true;
        int seq=generation;
        var ct=stop.Token;
        bool measured=false;
        try
        {
            bool active=GlobalDns.HasBackup;
            if(active)autoStart=false;
            if(!HasNetwork)
            {
                Status("正在等待网络");
                pending=10;
                return;
            }
            if(!active && !autoStart){Status("未开启全局保护");return;}
            var remote=monitor??=new Resolver();
            var snapshot=await remote.MeasureAsync(true,ct);
            if(!watching || seq!=generation)return;
            History.Add(snapshot.Millis);
            measured=true;
            if(snapshot.HasStats && (Baseline==null || Baseline.Secondary!=snapshot.Secondary ||
                Baseline.Queries>snapshot.Queries || Baseline.Bytes>snapshot.Bytes))Baseline=snapshot;

            if(!active)
            {
                if(!TakeAutoStart() || GlobalDns.HasBackup)return;
                if(!MachineService.IsBundle){Status("请使用发布版开启保护");return;}
                // Only an explicit enable-at-start preference can request UAC.
                authorizing=true;
                var result=await GlobalDns.Request(true);
                if(result!=Outcome.Ok)
                {
                    Status("未自动开启保护");
                    Alert(GlobalDns.Explain(result));
                    return;
                }
            }
            var valid=await Task.Run(()=>MachineService.Running && GlobalDns.Read() is {} saved &&
                AdapterDns.Matches(saved),ct);
            if(!watching || seq!=generation)return;
            if(!valid || !await GlobalDns.VerifyWindows(remote,ct))throw new InvalidOperationException();
            if(watching && seq==generation)Status("全局 DNS 保护已开启");
        }
        catch(Exception)
        {
            if(!watching || seq!=generation)return;
            if(!measured)History.Add(null);
            Status("等待重新验证");
            pending=15;
            if(seconds>=60 && seconds-alertAt>=300)
                Alert("无法确认全局保护，请从托盘打开面板检查。");
        }
        finally{checking=false;authorizing=false;}
    }

    void StopMonitoring()
    {
        if(!watching)return;
        watching=false;
        timer.Stop();
        timer.Tick-=Tick;
        NetworkChange.NetworkAddressChanged-=NetworkChanged;
        NetworkChange.NetworkAvailabilityChanged-=NetworkChanged;
        stop.Cancel();
        monitor?.Dispose();
        monitor=null;
    }
    public void Dispose()
    {
        if(disposed)return;
        disposed=true;
        StopMonitoring();
        stop.Dispose();
        tray.Visible=false;
        tray.ContextMenuStrip?.Dispose();
        tray.Dispose();
        icon.Dispose();
    }
}
