using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace YinSi;

public partial class PairWindow : Window
{
    private CancellationTokenSource? pending;
    private bool closed;

    internal DohEndpoint? Selected {get; private set;}
    readonly bool backup;
    public PairWindow(bool backup=false)
    {
        InitializeComponent();
        this.backup=backup;
        if(backup)
        {
            Title="配对备用 DNS 服务器";
            VerifyButton.Content="验证并选择";
            Notice.Text="备用服务器在主服务器故障时会收到查询。请选择你信任的另一台服务器。返回网络选项并保存后才会生效。";
        }
        MaxHeight = SystemParameters.WorkArea.Height;
        Closed += (_, _) =>
        {
            closed = true;
            pending?.Cancel();
            TokenBox.Clear();
        };
    }

    private void Error(string message, Control? input = null)
    {
        Notice.Foreground = new SolidColorBrush(Color.FromRgb(153, 65, 16));
        Notice.Text = message;
        input?.Focus();
    }

    private DohEndpoint? ReadFields()
    {
        string host = HostBox.Text.Trim();
        if (Uri.CheckHostName(host) != UriHostNameType.Dns || !host.Contains('.') || host.EndsWith('.'))
        {
            Error("请填写证书上的完整域名，例如 dns.example.com。", HostBox);
            return null;
        }
        string ip = AddressBox.Text.Trim();
        if (!IPAddress.TryParse(ip, out var address) || address.AddressFamily != AddressFamily.InterNetwork ||
            address.ToString() != ip)
        {
            Error("请填写服务器的 IPv4 地址，四组数字之间用英文句点分隔。", AddressBox);
            return null;
        }
        if (!int.TryParse(PortBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
            port is < 1 or > 65535)
        {
            Error("端口必须是 1 到 65535 之间的整数。", PortBox);
            return null;
        }
        string token = TokenBox.Password;
        if (token.Length != 64 || token.AsSpan().ContainsAnyExcept("0123456789abcdef".AsSpan()))
        {
            Error("请重新粘贴完整的 64 位配对码，不要包含空格、换行或网址。", TokenBox);
            return null;
        }
        try { return new DohEndpoint(host, ip, port, token); }
        catch (ArgumentException)
        {
            Error("服务器信息格式不正确，请核对域名、地址、端口和配对码。");
            return null;
        }
    }

    private async void VerifyAndSave(object sender, RoutedEventArgs e)
    {
        if (pending != null || closed) return;
        var endpoint = ReadFields();
        if (endpoint == null) return;

        using var attempt = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        pending = attempt;
        var ct = attempt.Token;
        Fields.IsEnabled = VerifyButton.IsEnabled = false;
        VerifyButton.Content = "正在验证…";
        Progress.Visibility = Visibility.Visible;
        Notice.Foreground = (Brush)FindResource("Teal");
        Notice.Text = "正在检查服务器证书和加密查询。取消后不会保存本次设置。";
        bool saving = false;
        try
        {
            using var resolver = new Resolver(endpoint);
            if(!(await resolver.MeasureAsync(true, ct)).HasStats)
                throw new InvalidOperationException();
            ct.ThrowIfCancellationRequested();
            Notice.Text = "正在验证配对接口…";
            bool unexpected = await resolver.Seen(Guid.NewGuid().ToString("N"), ct);
            ct.ThrowIfCancellationRequested();
            if (closed) return;
            if (unexpected)
            {
                Error("服务器返回的检测结果异常。请检查 DNS 服务版本和配对接口。");
                return;
            }
            saving = true;
            if(!backup)endpoint.Save();
            Selected=endpoint;
            DialogResult = true;
        }
        catch (OperationCanceledException)
        {
            if (!closed) Error("连接超时。请确认网络可用、域名和端口正确后重试。");
        }
        catch (Exception)
        {
            // HTTP exception text can contain the private endpoint path.
            if (!closed) Error(saving
                ? "已通过验证，但保存失败。请检查当前 Windows 账号的存储权限和磁盘空间。"
                : "未能通过验证。请核对域名、IPv4 地址、端口和配对码，并确认服务器证书有效。");
        }
        finally
        {
            pending = null;
            if (!closed)
            {
                Fields.IsEnabled = VerifyButton.IsEnabled = true;
                VerifyButton.Content = backup?"验证并选择":"验证并保存";
                Progress.Visibility = Visibility.Hidden;
            }
        }
    }
}
