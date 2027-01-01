using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace YinSi;

public partial class RelayWindow : Window
{
    readonly RelayPolicy original;
    readonly string? openedNetwork;
    readonly bool editable;
    DohEndpoint? backup;
    internal RelayPolicy? Selected { get; private set; }

    internal RelayWindow(RelayPolicy policy, bool active, bool upgrade)
    {
        InitializeComponent();
        MaxHeight = SystemParameters.WorkArea.Height;
        MaxWidth = SystemParameters.WorkArea.Width;
        original = policy;
        backup = policy.Backup;
        Caching.IsChecked = policy.Cache;
        ShowBackup();

        // Bind edits to the network present when the window opened. Unchecking
        // and checking the box cannot silently move a rule to another network.
        openedNetwork = LanDns.NetworkId();
        editable = openedNetwork != null && (policy.Local == null || policy.Local.Network == openedNetwork);
        LocalEnabled.IsChecked = policy.Local != null;
        if (editable && policy.Local is { } local)
        {
            ServerBox.Text = local.Server;
            SuffixBox.Text = string.Join(", ", local.Suffixes);
        }
        ShowLocal();
        LocalEnabled.Checked += ToggleLocal;
        LocalEnabled.Unchecked += ToggleLocal;

        ApplyButton.Content = upgrade ? "升级并应用" : active ? "保存并应用" : "保存";
        ApplyNote.Text = active || upgrade
            ? "应用时需要 Windows 管理员授权。隐私服务会短暂重启，期间查址可能暂停。"
            : "保存后，下次开启全局保护时生效。";
    }

    void ShowBackup()
    {
        BackupStatus.Text = backup != null
            ? ReferenceEquals(backup, original.Backup) ? "已配对" : "已验证，待保存"
            : original.Backup != null ? "待移除" : "未配对";
        BackupStatus.Foreground = (Brush)FindResource(backup == null ? "Sub" : "Teal");
        PairBackup.Content = backup == null ? "配对备用服务器" : "更换备用";
        RemoveBackup.Visibility = backup == null ? Visibility.Collapsed : Visibility.Visible;
    }

    void Pair(object sender, RoutedEventArgs e)
    {
        ErrorText.Visibility = Visibility.Collapsed;
        try
        {
            var dialog = new PairWindow(true) { Owner = this };
            if (dialog.ShowDialog() != true || dialog.Selected is not { } picked) return;
            var candidate = original with { Backup = picked };
            candidate.Validate();
            backup = picked;
            ShowBackup();
        }
        catch (ArgumentException) { Error("备用服务器必须与主服务器不同，请配对另一台服务器。"); }
        catch (Exception) { Error("未能完成配对。已有设置已保留，请稍后重试。"); }
    }

    void Remove(object sender, RoutedEventArgs e)
    {
        backup = null;
        ErrorText.Visibility = Visibility.Collapsed;
        ShowBackup();
    }

    void ShowLocal()
    {
        bool enabled = LocalEnabled.IsChecked == true;
        LocalDetails.Visibility = enabled ? Visibility.Visible : Visibility.Collapsed;
        RemovalNote.Visibility = !enabled && original.Local != null ? Visibility.Visible : Visibility.Collapsed;
        LocalFields.Visibility = editable ? Visibility.Visible : Visibility.Collapsed;
        BindingStatus.Foreground = editable ? (Brush)FindResource("Teal") : Brushes.SaddleBrown;
        BindingStatus.Text = editable
            ? original.Local == null ? "保存后将绑定到当前网络和网卡。" : "此规则已绑定当前网络和网卡。"
            : original.Local == null
                ? "无法确认唯一网络。请先关闭此项，待网络稳定后重新打开网络选项。"
                : "当前网络与原绑定不符或无法确认。只能保留原规则或关闭此项。匹配的域名在其他网络上会停止解析。";
    }

    void ToggleLocal(object sender, RoutedEventArgs e)
    {
        ErrorText.Visibility = Visibility.Collapsed;
        ShowLocal();
        if (LocalEnabled.IsChecked == true)
        {
            LocalDetails.BringIntoView();
            if (editable) ServerBox.Focus();
        }
    }

    void Error(string message, Control? input = null)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
        input?.BringIntoView();
        input?.Focus();
    }

    LanRule? ReadLocal()
    {
        if (LocalEnabled.IsChecked != true) return null;
        if (original.Local is { } previous && (!editable ||
            ServerBox.Text == previous.Server && SuffixBox.Text == string.Join(", ", previous.Suffixes)))
            return previous;
        if (!editable || openedNetwork != LanDns.NetworkId())
            throw new InvalidOperationException();
        var result = LanDns.Capture(ServerBox.Text, SuffixBox.Text);
        if (result.Network != openedNetwork || result.Network != LanDns.NetworkId())
            throw new InvalidOperationException();
        return result;
    }

    void Apply(object sender, RoutedEventArgs e)
    {
        LanRule? rule;
        try { rule = ReadLocal(); }
        catch (ArgumentException ex)
        {
            // LanDns.Capture returns fixed instructions, never the entered values.
            Error(ex.Message, ex.Message.Contains("IPv4", StringComparison.Ordinal) ? ServerBox : SuffixBox);
            return;
        }
        catch (Exception)
        {
            Error("无法确认原网络或内网 DNS 地址。请检查网卡及 DNS 地址，连接原网络后重新打开网络选项。");
            return;
        }
        var next = original with { Cache = Caching.IsChecked == true, Local = rule, Backup = backup };
        try { next.Validate(); }
        catch (ArgumentException ex) { Error(ex.Message); return; }
        catch (Exception) { Error("网络选项未通过验证，请核对内网与备用服务器设置。"); return; }
        Selected = next;
        DialogResult = true;
    }
}
