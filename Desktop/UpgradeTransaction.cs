using System.IO;

namespace YinSi;

// No registry, elevation or service access here. Exercise the same file
// transaction against a temporary directory in Checks/UpgradeProbe.
internal sealed class UpgradeTransaction(string exe,string key,Action<string,string> stage,
    Func<bool> owned,Func<bool> current,Action stop,Action start,Func<Task> verify)
{
    static void ReplaceFile(string next,string installed,string? previous)
    {
        for(int i=0;;i++)
        {
            try {File.Replace(next,installed,previous);return;}
            catch(IOException) when(i<12) {Thread.Sleep(200);}
            catch(UnauthorizedAccessException) when(i<12) {Thread.Sleep(200);}
        }
    }
    internal async Task<Outcome> Run()
    {
        string nextExe=exe+".next", nextKey=key+".next", prevExe=exe+".prev", prevKey=key+".prev";
        foreach(var file in new[]{nextExe,nextKey,prevExe,prevKey})
            if(File.Exists(file)||Directory.Exists(file))return Outcome.Update;
        bool touched=false,swapExe=false,swapKey=false,done=false;
        try
        {
            stage(nextExe,nextKey);
            if(!owned() || !current())return Outcome.Update;
            touched=true;
            stop();
            ReplaceFile(nextExe,exe,prevExe);swapExe=true;
            ReplaceFile(nextKey,key,prevKey);swapKey=true;
            start();
            await verify();
            done=true;
            return Outcome.Ok;
        }
        catch
        {
            if(!touched)return Outcome.Update;
            try
            {
                if(!owned())return Outcome.Recovery;
                if(swapKey || swapExe)stop();
                if(swapKey)ReplaceFile(prevKey,key,null);
                if(swapExe)ReplaceFile(prevExe,exe,null);
                start();
                return Outcome.Reverted;
            }
            catch{return Outcome.Recovery;}
        }
        finally
        {
            foreach(var file in new[]{nextExe,nextKey,prevExe,prevKey})
            {
                if(!done && (file==prevExe || file==prevKey))continue;
                try{if(File.Exists(file)&&!File.GetAttributes(file).HasFlag(FileAttributes.ReparsePoint))File.Delete(file);}catch{}
            }
        }
    }
}
