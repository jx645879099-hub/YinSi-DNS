using System.ServiceProcess;
namespace YinSi;
// Read-only service check. The CLI probe cannot start or remove a service.
internal static class MachineService
{
    public static bool Running
    {
        get
        {
            using var svc=new ServiceController("YinSiCommunityDns");
            return svc.Status==ServiceControllerStatus.Running;
        }
    }
    public static void CheckInstallLocation()=>throw new NotSupportedException();
    public static void Install()=>throw new NotSupportedException();
    public static void Remove()=>throw new NotSupportedException();
}
