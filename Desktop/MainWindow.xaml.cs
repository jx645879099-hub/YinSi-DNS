using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Forms=System.Windows.Forms;
using Brush=System.Windows.Media.Brush;
namespace YinSi;

public partial class MainWindow : Window
{
    readonly bool qa;
    readonly bool background;
    readonly Options options;
    Resolver? server;
    readonly Stopwatch clock=Stopwatch.StartNew();
    readonly CancellationTokenSource lifetime=new();
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(1)};
    readonly Queue<double> trafficSamples=new();
    static readonly Brush ok=Paint("#007668"),warn=Paint("#945825"),muted=Paint("#516974");
    static Brush Paint(string hex) => (Brush)new BrushConverter().ConvertFromString(hex)!;
    static readonly Brush neutralBg=Paint("#F0F4F6"),greenBg=Paint("#E3F6F0"),warnBg=Paint("#FFF2DD");
    static readonly Brush activeDot=Paint("#77F1CB"),idleDot=Paint("#98B4BE"),cautionDot=Paint("#FFCD84");
    static readonly Brush chartColor=Paint("#248E86");
    Forms.NotifyIcon? tray;
    System.Drawing.Icon? icon;
    BrowserCheck? check;
    bool online, busy, quitting, lanBusy, measuring, active, matched, windowsOk, verified, checkedChrome, chromeBusy;
    bool? custom;
    int generation;
    string eche="pending",working="";
    string? issue;
    long baseBytes=-1,baseQueries,prevNetwork=-1,totalNetwork;
    int seconds;
    long alertAt=-1000;
    DateTime verifiedAt;
    internal MainWindow(bool qa,bool background)
    {
        this.qa=qa;
        this.background=background;
        InitializeComponent();
        var work=SystemParameters.WorkArea;
        var factor=Math.Min(1,Math.Min((work.Width-12)/1020,(work.Height-12)/748));
        MinWidth=0; MinHeight=0; Width=1020*factor; Height=748*factor;
        if(qa || background){ShowInTaskbar=false;Opacity=0;ShowActivated=false;}
        options=qa?new Options():Options.Load();
        try{server=new Resolver();}catch{server=null;}
        Notify.IsChecked=options.Notify; AutoLaunch.IsChecked=options.EnableAtStart;
        try{ OnLogin.IsChecked=Options.Startup; }catch{OnLogin.IsEnabled=false;}
        timer.Tick+=Tick;
    }

    async void OnLoaded(object s, RoutedEventArgs e)
    {
        if(qa)
        {
            try
            {
                InitializeTray(false);
                prevNetwork=NetworkStatus.BytesTransferred();

                await Task.WhenAll(RefreshNetwork(),Inspect(true));
                UpdateScreen();
                SnapshotUi("main");
                var pairing=new PairWindow { ShowInTaskbar=false,ShowActivated=false,Opacity=0 };
                pairing.Show();pairing.UpdateLayout();
                var content=(FrameworkElement)pairing.Content;
                var view=new RenderTargetBitmap((int)content.ActualWidth,(int)content.ActualHeight,96,96,PixelFormats.Pbgra32);
                view.Render(content);
                var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(view));
                using(var image=File.Create("ui-pair.png"))png.Save(image);
                pairing.Close();
                Overlay.Visibility=Visibility.Visible; SnapshotUi("options"); Overlay.Visibility=Visibility.Collapsed;

                File.WriteAllText("ui-result.txt",$"paired={server!=null}; dns={online}; Chrome={RegularChrome.Installed}; lan={LanValue.Text}; system={SystemDnsValue.Text}; packaged={MachineService.IsBundle}; active={active}");
                Application.Current.Shutdown((server==null && !active) || online ? 0:1);
            }
            catch(Exception err){File.WriteAllText("ui-failure.txt",err.GetType().Name);Application.Current.Shutdown(2);}
            return;
        }
        InitializeTray();
        NetworkChange.NetworkAddressChanged+=NetworkChanged;
        if(background){Hide();Opacity=1;ShowActivated=true;}
        prevNetwork=NetworkStatus.BytesTransferred();
        timer.Start();
        _=RefreshNetwork();
        await Inspect(true);
        if(!active && options.EnableAtStart && online && !quitting)await Change(true);
        else if(background && !active && options.EnableAtStart && !online)Alert("无法自动开启保护，请打开面板检查私人服务器。");
    }

    void SnapshotUi(string id)
    {
        Surface.UpdateLayout();
        var bmp=new RenderTargetBitmap(1018,744,96,96,PixelFormats.Pbgra32);
        bmp.Render(Surface);
        var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(bmp));
        using var stream=File.Create("ui-"+id+".png");png.Save(stream);
    }

    void InitializeTray(bool visible=true)
    {
        using var resource=Application.GetResourceStream(new Uri("pack://application:,,,/shield.ico")).Stream;
        icon=new System.Drawing.Icon(resource,32,32);
        tray=new Forms.NotifyIcon{Icon=icon,Text="隐私 · 全局 DNS 保护",Visible=visible};
        var menu=new Forms.ContextMenuStrip();
        menu.Items.Add("打开面板",null,(_,_)=>ShowApp());
        menu.Items.Add("网站隐私检测",null,(_,_)=>{ShowApp();SiteClick(this,new());});
        menu.Items.Add("重新检测",null,async (_,_)=>{ShowApp();await Recheck();});
        menu.Items.Add("恢复原网络",null,async (_,_)=>{ShowApp();await Change(false);});
        menu.Items.Add("退出面板（保留网络设置）",null,(_,_)=>Quit(this,new()));
        tray.ContextMenuStrip=menu;
        tray.MouseClick+=(_,e)=>{if(e.Button==Forms.MouseButtons.Left)ShowApp();};
        tray.BalloonTipClicked+=(_,_)=>ShowApp();
    }

    void NetworkChanged(object? sender,EventArgs args)
    {
        if(lifetime.IsCancellationRequested)return;
        Dispatcher.InvokeAsync(async ()=>{
            if(quitting || busy)return;
            site?.NetworkChanged();
            int id=++generation;
            windowsOk=matched=false;ClearChrome();prevNetwork=-1;
            UpdateScreen();
            await Task.Delay(1300);
            if(id==generation && !busy && !quitting)await Recheck();
        });
    }
    void Alert(string msg)
    {
        Foot.Text=msg;
        if(!options.Notify || tray==null || clock.Elapsed.TotalSeconds-alertAt<30)return;
        alertAt=(long)clock.Elapsed.TotalSeconds;
        tray.ShowBalloonTip(6500,"隐私 · 连接提醒",msg,Forms.ToolTipIcon.Warning);
    }
    void Tick(object? s,EventArgs e)
    {
        ++seconds;
        Elapsed.Text=clock.Elapsed.ToString(@"hh\:mm\:ss");
        long now=NetworkStatus.BytesTransferred();
        long delta=prevNetwork<0 || now<0 ? 0:Math.Max(0,now-prevNetwork);
        prevNetwork=now;
        totalNetwork+=delta;
        Total.Text=now<0?"—":FormatBytes(totalNetwork);
        trafficSamples.Enqueue(delta);
        if(trafficSamples.Count>31)trafficSamples.Dequeue();
        if(IsVisible)Plot();
        if(seconds%15==0 && !busy && !chromeBusy && (active||IsVisible))_=Inspect(seconds%60==0);
        if(seconds%180==0 && (active||IsVisible))_=RefreshNetwork();
    }
    void Plot()
    {
        Traffic.Children.Clear();
        var data=trafficSamples.ToArray();
        double max=Math.Max(1024,data.Max());
        var line=new Polyline{Stroke=chartColor,StrokeThickness=1.9,StrokeLineJoin=PenLineJoin.Round};
        var area=new Polygon{Fill=new LinearGradientBrush(Color.FromArgb(81,36,153,130),Color.FromArgb(2,36,153,130),90)};
        line.Points.Add(new(0,44));area.Points.Add(new(0,47));area.Points.Add(new(0,44));
        for(int i=0;i<data.Length;i++)
        {
            var p=new Point(124-(data.Length-i-1)*4.05,44-data[i]/max*39);
            area.Points.Add(p);line.Points.Add(p);
        }
        area.Points.Add(new(124,47));
        Traffic.Children.Add(area);Traffic.Children.Add(line);
    }

    static string FormatBytes(long value)
    {
        var amount=(double)value;
        string[] units={"B","KB","MB","GB","TB"};
        int i=0;
        for(;amount>=1024 && i<units.Length-1;i++)amount/=1024;
        return amount.ToString(i==0?"0":"0.##")+" "+units[i];
    }

    static void Chip(Border box, TextBlock label, TextBlock detail, string value,string text,bool? state=null)
    {
        label.Text=value;
        label.Foreground=state==true?ok:state==false?warn:muted;
        box.Background=state==true?greenBg:state==false?warnBg:neutralBg;
        detail.Text=text;
    }

    async Task RefreshNetwork()
    {
        if(lanBusy)return;
        lanBusy=true;
        try
        {
            var r=await NetworkStatus.InspectAsync(lifetime.Token);
            Chip(LanChip,LanValue,LanDetail,r.LanTitle,r.LanSafe==true?"公用网络防火墙已开启，默认阻止未经允许的入站连接。":r.LanDetail,r.LanSafe);
            AdapterLabel.Text=r.Adapter+" · 全部收发";
        }catch(OperationCanceledException){}
        catch{Chip(LanChip,LanValue,LanDetail,"未知","无法读取 Windows 网络配置");}
        finally{lanBusy=false;}
    }

    bool Ready=>active && online && matched && windowsOk;
    void ClearChrome()
    {
        checkedChrome=verified=false;
        eche="pending";
        check?.Dispose();check=null;
        chromeBusy=false;
    }

    async Task Inspect(bool full)
    {
        if(quitting)return;
        int seq=++generation;
        bool before=Ready;
        bool previous=active;
        measuring=true;
        active=GlobalDns.HasBackup;
        if(!active || previous!=active){matched=windowsOk=false;ClearChrome();}
        UpdateScreen();
        try
        {
            bool configured=false;
            if(active)
            {
                configured=await Task.Run(()=>
                {
                    try{return GlobalDns.Read() is {} snapshot && MachineService.Running && AdapterDns.Matches(snapshot);}
                    catch{return false;}
                });
            }
            if(seq!=generation || quitting)return;
            matched=configured;
            if(!matched)windowsOk=false;
            bool? chrome=RegularChrome.CustomDns;
            if(custom!=chrome)ClearChrome();
            custom=chrome;
            if(server==null)throw new InvalidDataException();
            var snapshot=await server.MeasureAsync(full||!online,lifetime.Token);
            if(seq!=generation || quitting)return;
            if(baseBytes<0 || snapshot.Bytes<baseBytes || snapshot.Queries<baseQueries)
            {baseBytes=snapshot.Bytes;baseQueries=snapshot.Queries;}
            DnsTotal.Text=FormatBytes(snapshot.Bytes-baseBytes);
            QueryCount.Text=(snapshot.Queries-baseQueries).ToString("N0")+" 次查询";
            online=true;
            Chip(PrivateChip,PrivateValue,PrivateDetail,$"在线  {snapshot.Millis} ms","自建服务器  ·  连接已加密",true);
            if(matched && (full || !windowsOk))
            {
                bool answer=false;
                try{answer=await GlobalDns.VerifyWindows(server,lifetime.Token);}catch{}
                if(seq!=generation || quitting)return;
                windowsOk=answer;
            }
        }
        catch
        {
            if(seq!=generation || quitting)return;
            online=windowsOk=false;
            Chip(PrivateChip,PrivateValue,PrivateDetail,server==null?"未配对":"不可用",
                server==null?"点击上方按钮连接自己的服务器。":"检查网络或稍后重试。恢复原网络无需联网。",false);
        }
        finally
        {
            if(seq==generation && !quitting)
            {
                measuring=false;
                if(!Ready)ClearChrome();
                if(active && !Ready && (before||full) && !busy)
                    Alert("无法确认全局保护。请打开面板重新检测，必要时恢复原网络。");
                UpdateScreen();
            }
        }
    }
    void Indicators()
    {
        if(Ready)
            Chip(SystemDnsChip,SystemDnsValue,SystemDnsDetail,"已验证","系统测试查询已通过本机服务送达私人服务器。",true);
        else if(active)
            Chip(SystemDnsChip,SystemDnsValue,SystemDnsDetail,measuring?"检查中":"未确认",
                measuring?"正在核对网卡、服务和真实查询。":!matched?"网卡或服务发生变化，请重新检测或恢复原网络。":"未确认系统查询到达私人服务器。",measuring?null:false);
        else
            Chip(SystemDnsChip,SystemDnsValue,SystemDnsDetail,"未接管","沿用原来的网卡设置。开启时会先保存原设置。");
        if(verified && Ready)
            Chip(VerifyChip,VerifyValue,VerifyDetail,"已验证",$"{verifiedAt:HH:mm:ss} 的 Chrome 测试查询已送达。",true);
        else if(chromeBusy)
            Chip(VerifyChip,VerifyValue,VerifyDetail,"检测中","正在核对原来 Chrome 的查询路径…");
        else if(checkedChrome)
            Chip(VerifyChip,VerifyValue,VerifyDetail,"未验证","请检查 Chrome 是否使用了其他安全 DNS 或代理。",false);
        else if(custom==true)
            Chip(VerifyChip,VerifyValue,VerifyDetail,"自定义","Chrome 设置了其他 DNS，可能不跟随 Windows。",false);
        else
            Chip(VerifyChip,VerifyValue,VerifyDetail,Ready?"待验证":"未检测",Ready?"点「验证当前 Chrome」，只打开一个测试标签页。":"保留账号、插件和书签。开启后可以单独验证。");
        if(eche=="encrypted")
            Chip(EchChip,EchValue,EchDetail,"样本已隐藏","仅这次 Cloudflare 连接使用了 ECH，其他网站需另查。",true);
        else if(eche=="plaintext")
            Chip(EchChip,EchValue,EchDetail,"样本未隐藏","此次测试的握手没有隐藏域名。",false);
        else
            Chip(EchChip,EchValue,EchDetail,chromeBusy?"检测中":eche=="unknown"?"暂不确定":"待验证","验证 Chrome 时测试一个样本，结果因网站而异。");
        Chip(FallbackChip,FallbackValue,FallbackDetail,matched?"仅加密":"隐私优先",
             "本机服务断线后不转发到普通 DNS，可能暂时打不开网站。",matched?true:null);
    }
    void UpdateScreen()
    {
        bool ready=Ready;
        string title="准备开启全局保护",detail="沿用原来的 Chrome。授权后，系统服务会持续运行，直到你关闭保护。",
            tag="Windows 系统查址",action="开启全局保护";
        Brush color=idleDot;
        if(active)
        {
            title="全局保护需要检查";tag="已保留原网络备份";
            detail="本机服务、网卡或查询路径未通过验证。请重新检测，或恢复原网络。";
            color=cautionDot;action="重新检测";
            if(ready)
            {
                title="全局 DNS 保护已开启";tag="Windows 查询已验证";color=activeDot;
                detail=verified?"继续使用原来的 Chrome。仅验证了本次查询，部分网站仍会暴露站名。":
                    "直接用原来的 Chrome。可选验证只打开一个标签页，登录状态保持原样。";
                action=verified?"再次验证 Chrome":"验证当前 Chrome";
                if(!verified && (custom==true||checkedChrome))
                {
                    detail="当前 Chrome 还未通过验证，可能另设了安全 DNS。请先核实再浏览。";
                    color=cautionDot;
                }
            }
        }
        if(!online && !measuring)
        {
            title=server==null?"请检查本机配对":"私人服务器暂不可用";
            detail=active?"已保留备份，必要时可离线恢复原网络。恢复后可能使用普通 DNS。":
                          "未切换网络。请检查网络连接和当前账号配对后重试。";
            tag="未能确认加密连接";action="重新检测";color=cautionDot;
        }
        if(server==null && !active && !measuring)
        {
            title="连接你的 DNS 服务器";detail="准备好服务器域名、IPv4 地址、端口和访问码。配对不会修改网络。";
            tag="首次使用";color=idleDot;action="配对服务器";
        }
        PairButton.IsEnabled=!active&&!busy&&!measuring&&!chromeBusy;
        if(issue!=null)
        {
            title=ready?"全局 DNS 保护已开启":active?"请先恢复原网络":"未开启全局保护";
            detail=issue;tag="操作提示";color=cautionDot;
        }
        if(measuring && !ready && !busy)
        {title="正在检查连接";tag="检查中";detail="正在核实本机状态和私人解析服务。";}
        if(chromeBusy)
        {title="正在验证当前 Chrome";detail="已请求打开测试标签页，请稍候。这个操作不会修改 Chrome 设置。";action="正在验证…";}
        if(busy)
        {
            title=working;tag="正在切换";color=idleDot;action="处理中…";
            detail="如 Windows 弹出管理员权限提示，请核对程序后确认。请等检测完成。";
        }
        TitleText.Text=title; Hint.Text=detail; Eyebrow.Text=tag; Dot.Fill=color;
        LockShape.Data=Geometry.Parse(ready?"M219,101 V88 C219,60 259,60 259,88 V101":"M219,101 V88 C219,60 259,60 259,87");
        ActionTitle.Text=action;
        SiteButton.IsEnabled=!busy&&!chromeBusy;
        Primary.IsEnabled=!busy&&!chromeBusy&&!measuring;
        Stop.Visibility=active?Visibility.Visible:Visibility.Collapsed;
        Stop.IsEnabled=!busy;
        Stop.Content=ready?"关闭保护":"恢复原网络";
        Retry.IsEnabled=Primary.IsEnabled;
        RetryText.Text=measuring||busy?"正在检测":"重新检测";
        AboutBtn.Visibility=active?Visibility.Collapsed:Visibility.Visible;
        if(tray!=null)tray.Text="隐私 · "+title;
        Indicators();
    }

    async Task Change(bool enable)
    {
        if(busy||quitting||qa)return;
        site?.NetworkChanged();
        ++generation;ClearChrome();measuring=false;busy=true;issue=null;
        working=enable?"正在开启全局保护":"正在恢复原网络";
        UpdateScreen();
        try
        {
            if(!enable)
            {
                options.EnableAtStart=false;AutoLaunch.IsChecked=false; SaveOptions();
                if(!GlobalDns.HasBackup){Foot.Text="没有待恢复的网卡备份，原有网络未改动。";return;}
            }
            else
            {
                if(GlobalDns.HasBackup)return;
                try {await Task.Run(()=>AdapterDns.Capture());}
                catch(InvalidOperationException ex){issue=ex.Message;return;}
                if(!MachineService.IsBundle){issue=GlobalDns.Explain(Outcome.NotPackaged);return;}
            }
            var result=await GlobalDns.Request(enable);
            if(result!=Outcome.Ok)issue=GlobalDns.Explain(result);
            else Foot.Text=enable?"保护随系统启动。退出面板只停止监测，点「关闭保护」恢复网络。":
                "原网络已恢复，本机加密服务已移除。未更改 Chrome。";
        }
        catch {issue=GlobalDns.Explain(Outcome.Unknown);}
        finally
        {
            busy=false;matched=windowsOk=false;
            _=RefreshNetwork();
            await Inspect(true);
            if(issue!=null && !quitting){ShowApp();Alert(issue);}
            UpdateScreen();
        }
    }

    async Task ChromeTest()
    {
        if(busy||!Ready||chromeBusy||server==null)return;
        if(GlobalDns.Elevated)
        {Alert("请以普通用户身份重新打开面板再验证 Chrome。");return;}
        ClearChrome();issue=null;
        chromeBusy=true;UpdateScreen();
        int id=generation;
        try
        {
            var probe=check=new BrowserCheck();
            RegularChrome.OpenTest(probe);
            var start=Stopwatch.StartNew();
            while(start.Elapsed.TotalSeconds<21 && check==probe)
            {
                await Task.Delay(450,lifetime.Token);
                if(id!=generation || check!=probe)return;
                if(!probe.Seen)probe.Seen=await server.Seen(probe.Nonce,lifetime.Token);
                if(probe.Seen && probe.Ech!="pending")break;
            }
            if(id!=generation||check!=probe)return;
            verified=probe.Seen;verifiedAt=DateTime.Now;
            eche=probe.Ech=="pending"?"unknown":probe.Ech;
            if(!verified)Alert("Chrome 的测试查询没有得到确认。请检查浏览器的安全 DNS 设置。");
            else Foot.Text="Chrome 测试已结束。网页、图片和视频仍走原来的网络。";
        }
        catch
        {
            if(id==generation)Alert("未能完成验证，请确认已安装桌面版 Chrome，稍后重试。");
        }
        finally
        {
            if(id==generation)
            {
                checkedChrome=true;chromeBusy=false;
                UpdateScreen();
            }
        }
    }
    async void StartClick(object s,RoutedEventArgs e)
    {
        if(busy||chromeBusy||measuring)return;
        if(!active && server==null){PairClick(s,e);return;}
        if(Ready)await ChromeTest();
        else if(active||!online)await Recheck();
        else await Change(true);
    }
    async void PairClick(object s,RoutedEventArgs e)
    {
        if(active||busy||chromeBusy||measuring||qa||GlobalDns.HasBackup)return;
        if(GlobalDns.Elevated){SettingsInfo.Text="请以普通用户身份打开面板再配对。";Alert(SettingsInfo.Text);return;}
        DismissSettings(s,e);
        busy=true;
        working="正在配对";
        try
        {
            if(new PairWindow{Owner=this}.ShowDialog()!=true)return;
            var replacement=new Resolver();
            server?.Dispose();
            server=replacement;
            baseBytes=-1;
            issue=null;
            Foot.Text="配对成功。点击开启全局保护才会切换网卡 DNS。";
        }
        catch {issue="配对失败。请检查本地目录的访问权限和服务器配置。";}
        finally {busy=false;await Inspect(true);}
    }
    async Task Recheck()
    {
        if(busy||quitting||chromeBusy)return;
        issue=null;
        _=RefreshNetwork();
        await Inspect(true);
    }
    async void RetryClick(object s,RoutedEventArgs e)=>await Recheck();
    async void StopClick(object s,RoutedEventArgs e)=>await Change(false);
    async void ResetClick(object s,RoutedEventArgs e){DismissSettings(s,e);await Change(false);}
    void SaveOptions()
    {
        try{options.Save();}
        catch{Foot.Text=SettingsInfo.Text="无法写入偏好设置，请检查 Windows 账号。";}
    }
    void SavePrefs(object s,RoutedEventArgs e)
    {
        try
        {
            if(s==OnLogin)Options.Startup=OnLogin.IsChecked==true;
            options.Notify=Notify.IsChecked==true;
            options.EnableAtStart=AutoLaunch.IsChecked==true;
            SaveOptions();
        }
        catch{OnLogin.IsChecked=false;SettingsInfo.Text="无法保存开机启动选项，请检查 Windows 启动应用。";}
    }
    SiteWindow? site;
    void SiteClick(object s,RoutedEventArgs e)
    {
        if(site!=null){site.Activate();return;}
        if(busy||chromeBusy||quitting)return;
        try
        {
            site=new SiteWindow(server){Owner=this};
            site.ShowDialog();
        }
        catch {Alert("无法打开检测窗口。请检查 Windows 环境后重试。");}
        finally {site=null;}
    }
    void OpenSettings(object s,RoutedEventArgs e)
    {
        Overlay.Visibility=Visibility.Visible;CloseSettingsButton.Focus();
    }
    void DismissSettings(object s,RoutedEventArgs e){Overlay.Visibility=Visibility.Collapsed;Primary.Focus();}
    void KeyDownHandler(object s,KeyEventArgs e){if(e.Key==Key.Escape)DismissSettings(s,e);}
    void Minimize(object s,RoutedEventArgs e)=>WindowState=WindowState.Minimized;
    void OnStateChanged(object? s, EventArgs e){if(WindowState==WindowState.Minimized && tray!=null){Hide();ShowInTaskbar=false;}}
    public void ShowApp(){Opacity=1;ShowInTaskbar=true;Show();WindowState=WindowState.Normal;Activate();}
    void Dismiss(object s,RoutedEventArgs e)=>Close();
    void Quit(object s,RoutedEventArgs e)
    {
        if(busy){SettingsInfo.Text="网络设置切换中，请稍候。";return;}
        if(site!=null){site.Close();return;}
        quitting=true;Close();
    }
    void OnClosing(object? s,CancelEventArgs e)
    {
        if(!qa && !quitting && (active||busy||chromeBusy))
        {
            e.Cancel=true;Hide();ShowInTaskbar=false;return;
        }
        quitting=true;
        timer.Stop();
        NetworkChange.NetworkAddressChanged-=NetworkChanged;
        lifetime.Cancel();ClearChrome();
        server?.Dispose();
        if(tray!=null){tray.Visible=false;tray.ContextMenuStrip?.Dispose();tray.Dispose();}
        icon?.Dispose();
    }
}
