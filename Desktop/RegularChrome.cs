using System;
using System.Diagnostics;
using System.IO;
using System.Security;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace YinSi;

// The check is optional. Let Chrome choose its normal running instance and
// profile. Never pass a profile path, debugging switch or resolver credential.
internal static class RegularChrome
{
    internal static string? Executable
    {
        get
        {
            foreach (var folder in new[] { Environment.SpecialFolder.ProgramFiles,
                         Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.LocalApplicationData })
            {
                var root = Environment.GetFolderPath(folder);
                if (!Path.IsPathFullyQualified(root)) continue;
                var path = Path.Combine(root, @"Google\Chrome\Application\chrome.exe");
                if (File.Exists(path)) return path;
            }
            return null;
        }
    }

    public static bool Installed => Executable != null;

    public static void OpenTest(BrowserCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);
        string url = check.Url;
        if (!Regex.IsMatch(url, @"\Ahttp://127\.0\.0\.1:[1-9][0-9]{0,4}/[0-9a-f]{32}/\z") ||
            !Uri.TryCreate(url, UriKind.Absolute, out var uri) || !uri.IsLoopback || uri.Port < 1)
            throw new InvalidOperationException("本机检查页的地址无效。");
        string exe = Executable ?? throw new FileNotFoundException("没有找到已安装的 Google Chrome。");
        var start = new ProcessStartInfo(exe) { UseShellExecute = false };
        start.ArgumentList.Add(url);
        using var process = Process.Start(start) ?? throw new IOException("无法在 Chrome 中打开检查页。");
    }

    // Advisory only. Chrome can also receive cloud policy or run elsewhere.
    // Read just the DNS preference from standard Local State, never a profile's
    // Preferences, history or cookies. Do not retain or return a template URL.
    public static bool? CustomDns
    {
        get
        {
            try
            {
                foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
                foreach (var key in new[] { @"Software\Policies\Google\Chrome",
                                            @"Software\Policies\Google\Chrome\Recommended" })
                {
                    using var policy = hive.OpenSubKey(key);
                    if (policy == null) continue;
                    foreach (var name in policy.GetValueNames())
                        if (name.Equals("UserDataDir", StringComparison.OrdinalIgnoreCase) ||
                            name.Equals("BuiltInDnsClientEnabled", StringComparison.OrdinalIgnoreCase) ||
                            name.StartsWith("DnsOverHttps", StringComparison.OrdinalIgnoreCase))
                            return null;
                }

                var root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!Path.IsPathFullyQualified(root)) return null;
                var path = Path.Combine(root, @"Google\Chrome\User Data\Local State");
                if (!File.Exists(path) || File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) return null;
                using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (file.Length > 16 * 1024 * 1024) return null;
                using var doc = JsonDocument.Parse(file);
                if (!doc.RootElement.TryGetProperty("dns_over_https", out var dns)) return false;
                string? mode = dns.TryGetProperty("mode", out var value) ? value.GetString() : null;
                if (mode == "secure") return true;
                if (mode == "off") return false;
                if (mode is not (null or "" or "automatic")) return null;
                return dns.TryGetProperty("templates", out var templates) && !templates.ValueEquals("");
            }
            catch (Exception e) when (e is IOException or SecurityException or UnauthorizedAccessException
                                      or JsonException or InvalidOperationException)
            {
                return null;
            }
        }
    }
}
