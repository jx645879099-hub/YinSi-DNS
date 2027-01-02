#if TRAY_TEST
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Interop;

namespace YinSi;

// Built only with -p:TrayTest=true. Separate instance names keep the real
// desktop app undisturbed. No network writes, no startup registration.
public partial class App
{
    async void RunTrayProbe(TrayHost tray)
    {
        const string log="tray-check.txt";
        void Verify(bool ok,string message)
        {
            File.AppendAllText(log,(ok?"PASS ":"FAIL ")+message+Environment.NewLine);
            if(!ok)throw new InvalidOperationException();
        }
        async Task Launch(bool silent)
        {
            var info=new ProcessStartInfo(Environment.ProcessPath!){
                UseShellExecute=false,WindowStyle=ProcessWindowStyle.Hidden,CreateNoWindow=true};
            info.ArgumentList.Add("--probe-child");
            if(silent)info.ArgumentList.Add("--tray");
            using var child=Process.Start(info)!;
            using var wait=new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await child.WaitForExitAsync(wait.Token);
            Verify(child.ExitCode==0,"secondary instance exited");
            await Task.Delay(350);
        }
        try
        {
            File.WriteAllText(log,"");
            Verify(Windows.Count==0 && MainWindow==null,"no WPF window at login");
            tray.SimulateOffline=true;
            await Task.Delay(2200);
            Verify(tray.TrayText.Contains("等待网络"),"login stays quiet while offline");
            Verify(Windows.Count==0 && MainWindow==null,"no WPF window after monitoring started");
            await Launch(true);
            Verify(Windows.Count==0 && MainWindow==null,"silent duplicate did not reveal a window");
            if(Environment.GetCommandLineArgs().Contains("--exit-only"))
            {
                tray.Exit();
                return;
            }
            tray.SimulateOffline=false;
            tray.SignalNetworkChange();
            for(int i=0;i<180 && tray.TrayText.Contains("等待网络");i++)await Task.Delay(100);
            Verify(Windows.Count==0 && !tray.TrayText.Contains("等待网络"),"retry on network change without a window");
            if(GlobalDns.HasBackup && Environment.GetCommandLineArgs().Contains("--verify-live"))
                Verify(tray.History.Last!=null && tray.TrayText.Contains("保护已开启"),"existing system DNS verified in tray");
            await Launch(false);
            for(int i=0;i<40 && MainWindow==null;i++)await Task.Delay(50);
            var panel=MainWindow as MainWindow??throw new InvalidOperationException();
            Verify(Windows.Count==1 && panel.IsVisible,"manual launch opens one panel");
            var handle=new WindowInteropHelper(panel).Handle;
            Verify(handle!=IntPtr.Zero,"first manual open creates a native window");
            panel.Close();
            await Task.Delay(250);
            Verify(!panel.IsVisible && Windows.Count==1,"close sends panel back to tray");
            await Launch(true);
            Verify(!panel.IsVisible,"duplicate login stays hidden after manual close");
            Verify(tray.Open()==panel && panel.IsVisible,"tray restores the same panel");
            panel.WindowState=WindowState.Minimized;
            await Task.Delay(350);
            Verify(!panel.IsVisible,"minimize hides panel");
            await Launch(false);
            Verify(panel.IsVisible && panel.WindowState==WindowState.Normal &&
                new WindowInteropHelper(panel).Handle==handle && Windows.Count==1,"manual reopen reuses original window");
            tray.Exit();
        }
        catch(Exception e)
        {
            File.AppendAllText(log,"FAIL "+e.GetType().Name+Environment.NewLine);
            Shutdown(3);
        }
    }
}
#endif
