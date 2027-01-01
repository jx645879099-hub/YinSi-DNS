using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace YinSi;

public partial class SiteWindow : Window
{
    readonly Resolver? server;
    CancellationTokenSource? work;
    bool closePending,networkChanged,normalizing;
    internal SiteWindow(Resolver? server)
    {
        this.server=server;
        InitializeComponent();
        var area=SystemParameters.WorkArea;
        double scale=Math.Min(1,Math.Min((area.Width-16)/712,(area.Height-16)/704));
        Width=712*scale;Height=704*scale;
        Loaded+=(_,_)=>Address.Focus();
        if(server==null||!SiteCheck.IsProtected())
        {
            Header("请先开启全局保护","回到主面板确认 Windows 系统 DNS 已验证，再进行检测。",false);
            Start.IsEnabled=false;Address.IsEnabled=false;Reset.IsEnabled=false;
        }
    }

    void Header(string title,string detail,bool? state=null)
    {
        Headline.Text=title;Summary.Text=detail;
        Glyph.Text=state switch{true=>"\uE73E",false=>"\uE7BA",_=>"\uE774"};
        Glyph.Foreground=new SolidColorBrush(state==false?Color.FromRgb(255,209,129):Color.FromRgb(117,234,210));
    }
    static void State(TextBlock control,string value,bool? good=null)
    {
        control.Text=value;
        control.Foreground=new SolidColorBrush(good switch{true=>Color.FromRgb(0,112,93),false=>Color.FromRgb(140,78,18),_=>Color.FromRgb(74,100,112)});
        control.Background=new SolidColorBrush(good switch{true=>Color.FromRgb(225,247,239),false=>Color.FromRgb(255,242,219),_=>Color.FromRgb(236,242,244)});
    }
    void Empty()
    {
        State(DnsState,"待检测");State(Offered,"待检测");State(Tls,"待检测");State(Ech,"待检测");
        DnsDetail.Text="核对 Windows 和临时 Chrome 的随机查询回执。";
        OfferDetail.Text="查询 DNS 的 HTTPS 记录，检查是否提供隐藏站名的配置。";
        TlsDetail.Text="验证这次主站连接的证书和加密传输。";
        EchDetail.Text="读取 Chrome 报告的本次 ECH 协商结果。";
        Header("主站的域名会暴露吗？","检测会真实连接目标主机。若该次连接未使用 ECH，网络可能看到站名。不能接受时请勿检测。");
    }
    void Changed(object sender,TextChangedEventArgs e)
    {
        if(!IsInitialized||work!=null||normalizing)return;
        Placeholder.Visibility=Address.Text.Length==0?Visibility.Visible:Visibility.Collapsed;
        Empty();
    }
    void SetInput(string host)
    {
        normalizing=true;
        Address.Text=host;Address.CaretIndex=host.Length;
        Placeholder.Visibility=host.Length==0?Visibility.Visible:Visibility.Collapsed;
        normalizing=false;
    }
    void Paste(object sender,DataObjectPastingEventArgs e)
    {
        e.CancelCommand();
        if(work!=null || !Address.IsEnabled)return;
        Empty();
        string? host=SiteAddress.Parse(e.SourceDataObject.GetData(DataFormats.UnicodeText) as string??"");
        SetInput(host??"");
        if(host==null)Invalid();
    }
    void Invalid()=>Header("请检查输入的网址","只接受公网域名或常规 HTTP / HTTPS 链接，不能含账号、密码、IP 或自定义端口。",false);
    void ResetClick(object sender,RoutedEventArgs e)
    {
        SetInput("");Empty();Address.Focus();
    }

    void Result(SiteResult result)
    {
        bool confirmed=result.ClientVerified;
        State(DnsState,confirmed?"两次已验证":"仅系统已验证",confirmed?true:null);
        DnsDetail.Text=confirmed?"两条随机测试查询均已送达。无法排除其他查询路径。":"仅确认了 Windows 的测试查询到达私人服务器。";
        State(Offered,result.OffersEch switch{true=>"已公布",false=>"未发现",_=>"无法确认"},result.OffersEch);
        OfferDetail.Text=result.OffersEch==true?"检测到 ECH 配置，是否使用取决于实际连接。":
            result.OffersEch==false?"本次 DNS 回答中没有发现 ECH 配置。":"记录不完整、存在别名或查询超时，不能确定。";
        if(result.Handshake is not {} h)
        {
            State(Tls,"未确认");State(Ech,"未确认");
            Header("暂时无法确认站名保护",result.Notice??"未能读取握手，不能据此判断是否安全。",false);
            return;
        }
        State(Tls,h.Tls=="QUIC"?"QUIC · 已加密":h.Tls,true);
        TlsDetail.Text=$"证书有效，传输已加密。HTTP {h.Status}"+(h.Redirect?"，未跟随跳转。":"。");
        State(Ech,h.Ech switch {true=>"本次已隐藏",false=>"本次未隐藏",_=>"未知"},h.Ech);
        EchDetail.Text=h.Ech switch {true=>"Chrome 确认已在这次主站连接中使用 ECH。",false=>"Chrome 确认这次连接没有使用 ECH。",_=>"浏览器未报告本次 ECH 状态。"};
        string when=$"本机 {DateTime.Now:HH:mm:ss} · ";
        if(h.Ech==true)
            Header("本次握手隐藏了站名",when+"网络仍能看到 IP 和流量。这个结果只适用于上方主机名的这一次连接。",true);
        else if(h.Ech==false)
            Header("本次握手未隐藏站名",when+"连接内容已加密，但网络管理员仍可能直接看到你连接的主机名。",false);
        else Header("浏览器没有报告 ECH 状态",when+"虽已验证 HTTPS，仍不能断定站名已隐藏。");
    }

    async void RunClick(object sender,RoutedEventArgs e)
    {
        if(work!=null){work.Cancel();Start.IsEnabled=false;return;}
        string? host=SiteAddress.Parse(Address.Text);
        Empty();
        if(host==null||server==null){SetInput("");Invalid();return;}
        SetInput(host);
        networkChanged=false;
        using var user=new CancellationTokenSource();
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(user.Token);
        deadline.CancelAfter(TimeSpan.FromSeconds(46));
        work=user;Address.IsReadOnly=true;Reset.IsEnabled=false;Start.Content="取消检测";
        State(DnsState,"检测中");
        Header("正在验证当前网络","先检查加密查址是否生效。");
        string? reason=null;
        try
        {
            var result=await Task.Run(()=>SiteCheck.Run(host,server,msg=>Dispatcher.InvokeAsync(()=>{
                if(work==user&&!deadline.IsCancellationRequested)Headline.Text=msg;
            }),deadline.Token));
            deadline.Token.ThrowIfCancellationRequested();
            Result(result);
        }
        catch(SiteCheckError ex){reason=ex.Message;}
        catch(Exception){reason="本次检测超时或连接中断。请检查网络和全局保护状态。";}
        finally
        {
            if(user.IsCancellationRequested)reason=networkChanged?"网络已变化，已停止检查。请在主面板重新检测网络。":"已取消检测。已经发出的请求无法撤回。";
            if(reason!=null)
            {
                Empty();State(DnsState,"未确认");State(Offered,"未确认");State(Tls,"未确认");State(Ech,"未确认");
                Header("未完成检测",reason,false);
            }
            work=null;Address.IsReadOnly=false;Reset.IsEnabled=true;Start.IsEnabled=true;Start.Content="再次检测";
            if(closePending)Close();
        }
    }

    internal void NetworkChanged()
    {
        if(work!=null){networkChanged=true;work.Cancel();}
        else if(Address.IsEnabled&&Address.Text.Length>0)
        {
            Empty();
            Header("网络已变化","上次的检查结果已清除。请先确认当前网络的保护状态。",false);
        }
    }
    void OnClosing(object? s,CancelEventArgs e)
    {
        if(work==null)return;
        e.Cancel=true;closePending=true;work.Cancel();Start.IsEnabled=false;
    }
    void KeyDownHandler(object s,KeyEventArgs e){if(e.Key==Key.Escape)Close();}
    void Back(object s,RoutedEventArgs e)=>Close();
    void Drag(object s,MouseButtonEventArgs e){if(e.ButtonState==MouseButtonState.Pressed)DragMove();}
}
