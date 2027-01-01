using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

namespace YinSi;

// Keep the desktop and Chrome launches unelevated. The elevated copy accepts
// only fixed operations. Updates verify the calling desktop account.
internal static class Entry
{
    [STAThread]
    public static int Main(string[] args)
    {
        if(args is ["--dns-service"])
        {
            if(Environment.UserInteractive || !MachineService.IsInstalledImage)return 4;
            using var svc=new LoopbackService();
            try {ServiceBase.Run(svc);}catch{return 5;}
            return 0;
        }
        if(args is ["--enable-dns"] or ["--restore-dns"] or ["--update-dns",_])
        {
            try
            {
                if(!GlobalDns.Elevated)return (int)Outcome.NotElevated;
                bool enable=args[0]=="--enable-dns";
                if(args[0]!="--restore-dns" && !MachineService.IsBundle)return (int)Outcome.NotPackaged;
                using var mutex=new Mutex(true,@"Global\YinSiCommunityDns.Management.v2",out bool first);
                if(!first)return (int)Outcome.Busy;
                if(args[0]=="--update-dns")
                {
                    if(WindowsIdentity.GetCurrent().User?.Value!=args[1])return (int)Outcome.NotElevated;
                    return (int)MachineService.Update().GetAwaiter().GetResult();
                }
                using var platform=new WindowsPlatform();
                var op=new DnsTransaction(platform);
                return (int)(enable?op.Enable().GetAwaiter().GetResult():op.Disable());
            }
            catch {return (int)Outcome.Unknown;}
        }
        if(!Environment.UserInteractive || MachineService.IsInstalledImage)return 4;
        var app=new App();
        app.InitializeComponent();
        return app.Run();
    }
}

internal sealed class LoopbackService : ServiceBase
{
    DnsRelay? relay;
    public LoopbackService()
    {
        ServiceName=MachineService.Name; AutoLog=false; CanStop=true;
    }
    protected override void OnStart(string[] args)
    {
        try
        {
            var raw=ProtectedData.Unprotect(File.ReadAllBytes(MachineService.Key),null,DataProtectionScope.LocalMachine);
            try {relay=new DnsRelay(RelayPolicy.Unpack(raw));}
            finally {CryptographicOperations.ZeroMemory(raw);}
            relay.Start();
            _=relay.Completion.ContinueWith(_=>Environment.Exit(5), TaskContinuationOptions.OnlyOnFaulted);
        }
        catch {relay?.Dispose(); throw new InvalidOperationException("Local DNS service failed to start.");}
    }
    protected override void OnStop()=>relay?.Dispose();
}

internal static partial class MachineService
{
    internal const string Name="YinSiCommunityDns";
    const string ServiceReg=@"SYSTEM\CurrentControlSet\Services\"+Name;
    static string Folder=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Name);
    internal static string Key=>Path.Combine(Folder,"relay.bin");
    static string Exe=>Path.Combine(Folder,"YinSiCommunityDns.exe");
    static string Command=>"\""+Exe+"\" --dns-service";
    internal static bool IsInstalledImage=>string.Equals(Environment.ProcessPath,Exe,StringComparison.OrdinalIgnoreCase);
#pragma warning disable IL3000
    internal static bool IsBundle=>typeof(Entry).Assembly.Location.Length==0 && Environment.Is64BitProcess;
#pragma warning restore IL3000
    static bool Owned()
    {
        using var service=Registry.LocalMachine.OpenSubKey(ServiceReg);
        if(service==null)return false;
        if(!string.Equals(service.GetValue("ImagePath") as string,Command,StringComparison.OrdinalIgnoreCase))
            throw new IOException("Unexpected service image.");
        return true;
    }
    public static bool Running
    {
        get
        {
            try
            {
                if(!Owned())return false;
                using var sc=new ServiceController(Name);
                return sc.Status==ServiceControllerStatus.Running;
            }
            catch {return false;}
        }
    }
    static void NotLinked(string item)
    {
        if((File.GetAttributes(item)&FileAttributes.ReparsePoint)!=0)throw new IOException();
    }
    public static void CheckInstallLocation()
    {
        if(!Path.IsPathFullyQualified(Folder)||Directory.Exists(Folder)||File.Exists(Folder)||Owned())throw new IOException();
    }
    static void Sc(params string[] args)
    {
        var start=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"sc.exe"))
        {
            UseShellExecute=false, CreateNoWindow=true, WindowStyle=ProcessWindowStyle.Hidden,
            WorkingDirectory=Environment.SystemDirectory
        };
        foreach(var arg in args)start.ArgumentList.Add(arg);
        using var sc=Process.Start(start)??throw new IOException();
        if(!sc.WaitForExit(15000)||sc.ExitCode!=0)throw new IOException("Service configuration failed.");
    }
    static void WriteKey(RelayPolicy policy,string path)
    {
        // sc.exe showsid YinSiCommunityDns. Grant only this specific service identity,
        // Administrators and SYSTEM permission to read the machine-bound copy.
        var acl=new FileSecurity();
        acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{"S-1-5-18","S-1-5-32-544"})
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),FileSystemRights.FullControl,AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-80-4049202997-2219499270-681143782-4021417359-2646172774"),
            FileSystemRights.ReadAndExecute,AccessControlType.Allow));
        var raw=policy.Pack();
        try
        {
            byte[] data=ProtectedData.Protect(raw,null,DataProtectionScope.LocalMachine);
            using var f=new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.Write,FileShare.None,4096,FileOptions.WriteThrough,acl);
            f.Write(data); f.Flush(true);
        }
        finally {CryptographicOperations.ZeroMemory(raw);}
    }
    public static void Install()
    {
        CheckInstallLocation();
        Directory.CreateDirectory(Folder);
        NotLinked(Folder);
        File.Copy(Environment.ProcessPath!,Exe,false);
        var policy=RelayPolicy.Load();
        WriteKey(policy,Key);
        Sc("create",Name,"binPath=",Command,"start=","auto","obj=",@"NT AUTHORITY\LocalService",
            "DisplayName=","YinSi DNS Community · 本机加密 DNS");
        if(!Owned())throw new IOException();
        Sc("sidtype",Name,"unrestricted");
        // The native bundle extractor runs before Main. Do not let the service
        // load its runtime from a temp folder shared with interactive users.
        using(var profile=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-19"))
        using(var serviceKey=Registry.LocalMachine.OpenSubKey(ServiceReg,true))
        {
            if(profile?.GetValue("ProfileImagePath") is not string home || !Path.IsPathFullyQualified(home))
                throw new IOException();
            var cache=Path.Combine(home,@"AppData\Local\YinSiCommunityDnsRuntime");
            serviceKey!.SetValue("Environment",new[]{"DOTNET_BUNDLE_EXTRACT_BASE_DIR="+cache},RegistryValueKind.MultiString);
        }
        Sc("description",Name,"仅在本机接收 Windows 查址请求，使用加密连接转发。请从「隐私」恢复网络后再停用。");
        Sc("failure",Name,"reset=","86400","actions=","restart/3000/restart/10000/restart/30000");
        using var service=new ServiceController(Name);
        service.Start();
        service.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(20));
        Sc("failureflag",Name,"1");
        Mark(policy);
    }
    public static void Remove()
    {
        if(Owned())
        {
            using(var s=new ServiceController(Name))
            {
                if(s.Status!=ServiceControllerStatus.Stopped)
                {
                    if(s.Status!=ServiceControllerStatus.StopPending)s.Stop(false);
                    s.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(15));
                }
            }
            Sc("delete",Name);
        }
        if(!Directory.Exists(Folder))return;
        NotLinked(Folder);
        foreach(var path in new[]{Key,Exe,Key+".next",Exe+".next",Key+".prev",Exe+".prev"})
        {
            if(!File.Exists(path))continue;
            NotLinked(path);
            for(int n=0;;n++)
            {
                try {File.Delete(path);break;}
                catch(IOException) when(n<12) {Thread.Sleep(200);}
                catch(UnauthorizedAccessException) when(n<12) {Thread.Sleep(200);}
            }
        }
        Directory.Delete(Folder,recursive:false);
    }
}
