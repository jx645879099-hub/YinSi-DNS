using YinSi;

foreach(string scenario in new[]{"success","stage","owner","network","stop","key","start","verify","recovery","interrupted"})
{
    string root=Directory.CreateTempSubdirectory("relay-test-").FullName;
    string image=Path.Combine(root,"image"),key=Path.Combine(root,"key");
    File.WriteAllText(image,"original");
    File.WriteAllText(key,"original");
    int starts=0, stops=0;
    try
    {
        if(scenario=="interrupted")File.WriteAllText(key+".prev","prior");
        var tx=new UpgradeTransaction(image,key,(i,k)=>{
            File.WriteAllText(i,"new");
            if(scenario=="stage")throw new IOException();
            if(scenario!="key")File.WriteAllText(k,"new");
        },()=>scenario!="owner",()=>scenario!="network",
        ()=>{stops++;if(scenario=="stop")throw new IOException();},
        ()=>{
            starts++;
            if(scenario=="start" && starts==1 || scenario=="recovery")throw new IOException();
        },
        ()=>{
            if(File.ReadAllText(image)!="new"||File.ReadAllText(key)!="new"||scenario=="verify")
                throw new IOException();
            return Task.CompletedTask;
        });
        var result=await tx.Run();
        var expected=scenario switch
        {
            "stage" or "owner" or "network" or "interrupted"=>Outcome.Update,
            "success"=>Outcome.Ok,
            "recovery"=>Outcome.Recovery,
            _=>Outcome.Reverted
        };
        var version=scenario=="success"?"new":"original";
        if(result!=expected || File.ReadAllText(image)!=version || File.ReadAllText(key)!=version ||
            (expected==Outcome.Update && (starts!=0||stops!=0)) ||
            (expected==Outcome.Reverted && starts<1) ||
            (scenario=="interrupted" && File.ReadAllText(key+".prev")!="prior") ||
            Directory.GetFiles(root).Length!=(scenario=="interrupted"?3:2))
            throw new Exception("FAIL "+scenario);
        Console.WriteLine("PASS "+scenario);
    }
    finally
    {
        foreach(var path in Directory.EnumerateFiles(root))File.Delete(path);
        Directory.Delete(root);
    }
}
namespace YinSi
{
    internal enum Outcome { Ok, Update, Reverted, Recovery }
}
