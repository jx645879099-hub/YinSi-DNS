using Microsoft.Win32;
using System.IO;
using System.Security.Cryptography;
using System.ServiceProcess;

namespace YinSi;

// No adapter writes during an upgrade. Stage the new files first and keep
// the previous pair until the new service and both loopbacks are verified.
internal static partial class MachineService
{
    internal static bool NeedsUpdate(RelayPolicy policy)
    {
        try
        {
            using var key=Registry.LocalMachine.OpenSubKey(GlobalDns.RegistryPath);
            return key?.GetValue("RelayVersion") as string!=Revision(policy);
        }
        catch{return true;}
    }
    static string Revision(RelayPolicy policy)=>typeof(Entry).Assembly.GetName().Version+"-"+policy.Stamp;
    static void Mark(RelayPolicy policy)
    {
        using var key=Registry.LocalMachine.OpenSubKey(GlobalDns.RegistryPath,true);
        key!.SetValue("RelayVersion",Revision(policy));
    }
    static void Halt(ServiceController sc)
    {
        sc.Refresh();
        if(sc.Status==ServiceControllerStatus.Stopped)return;
        if(sc.Status!=ServiceControllerStatus.StopPending)sc.Stop(false);
        sc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(18));
    }
    static void Resume(ServiceController sc)
    {
        sc.Refresh();
        if(sc.Status==ServiceControllerStatus.StopPending)
            sc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(18));
        if(sc.Status==ServiceControllerStatus.Stopped)sc.Start();
        sc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(20));
    }
    internal static async Task<Outcome> Update()
    {
        if(!Running || GlobalDns.Read() is not {} snapshot || !AdapterDns.Matches(snapshot))return Outcome.Update;
        NotLinked(Folder);NotLinked(Exe);NotLinked(Key);
        var policy=RelayPolicy.Load();
        var old=ProtectedData.Unprotect(File.ReadAllBytes(Key),null,DataProtectionScope.LocalMachine);
        try
        {
            var paired=RelayPolicy.Unpack(old).Primary;
            if(paired.Root!=policy.Primary.Root || paired.Ip!=policy.Primary.Ip)return Outcome.Update;
        }
        finally{CryptographicOperations.ZeroMemory(old);}
        using var resolver=new Resolver(policy);
        try{await resolver.MeasureAsync(true,CancellationToken.None);}
        catch{return Outcome.Offline;}

        using var sc=new ServiceController(Name);
        var update=new UpgradeTransaction(Exe,Key,(nextExe,nextKey)=>
        {
            File.Copy(Environment.ProcessPath!,nextExe,false);
            WriteKey(policy,nextKey);
        },Owned,()=>AdapterDns.Matches(snapshot)&&GlobalDns.Read()==snapshot,
        ()=>Halt(sc),()=>Resume(sc),async ()=>
        {
            if(!await GlobalDns.ProbeLocal(resolver,53,CancellationToken.None) ||
               !AdapterDns.Matches(snapshot) || !await GlobalDns.VerifyWindows(resolver,CancellationToken.None)
               || !Running || !AdapterDns.Matches(snapshot))throw new IOException();
            Mark(policy);
        });
        return await update.Run();
    }
}
