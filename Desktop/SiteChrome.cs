using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace YinSi;

internal sealed record SiteHandshake(string Tls,bool? Ech,int Status,bool Redirect);

// A single disposable Chrome process, with anonymous pipes instead of a TCP
// debugger. No attachment to an existing browser or access to its profile.
internal sealed class SiteChrome
{
    readonly AnonymousPipeServerStream input=new(PipeDirection.In,HandleInheritability.Inheritable);
    readonly AnonymousPipeServerStream output=new(PipeDirection.Out,HandleInheritability.Inheritable);
    readonly byte[] buf=new byte[16384];
    int offset,count,seq;
    string? session;
    string frame="",expected="",request="";
    bool allowed;
    SiteHandshake? answer;

    public static Task<SiteHandshake?> TestAsync(string host,Func<string,CancellationToken,Task<bool>> receipt,
        Action<string> progress,CancellationToken ct) =>
        Task.Run(()=>new SiteChrome().Run(host,receipt,progress,ct),ct);

    async Task<SiteHandshake?> Run(string host,Func<string,CancellationToken,Task<bool>> receipt,
        Action<string> progress,CancellationToken ct)
    {
        using var reader=input;
        using var writer=output;
        if(SiteAddress.Parse(host)!=host)throw new ArgumentException();
        string chrome=RegularChrome.Executable??throw new FileNotFoundException();
        var dir=Directory.CreateTempSubdirectory("YinSi-Site-");
        try
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(23));
            var token=deadline.Token;
            var info=new ProcessStartInfo(chrome){UseShellExecute=false,CreateNoWindow=true,
                WindowStyle=ProcessWindowStyle.Hidden,RedirectStandardError=true,RedirectStandardOutput=true};
            foreach(var arg in new[]{"--headless","--no-first-run","--no-default-browser-check",
                "--disable-background-networking","--disable-extensions","--disable-sync","--disable-default-apps",
                "--disable-crash-reporter","--incognito","--user-data-dir="+dir.FullName,
                "--remote-debugging-pipe","--remote-debugging-io-pipes="+output.GetClientHandleAsString()+","+input.GetClientHandleAsString(),
                "about:blank"}) info.ArgumentList.Add(arg);
            using var p=Process.Start(info)??throw new IOException();
            static void End(Process own){try{if(!own.HasExited)own.Kill(true);}catch{}}
            using var cancel=token.Register(()=>End(p));
            try
            {
                output.DisposeLocalCopyOfClientHandle();
                input.DisposeLocalCopyOfClientHandle();
                _=p.StandardError.BaseStream.CopyToAsync(Stream.Null);
                _=p.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
                Call("Browser.setDownloadBehavior",new {behavior="deny"});
                string id=Call("Target.createTarget",new {url="about:blank"})["targetId"]!.ToString();
                session=Call("Target.attachToTarget",new {targetId=id,flatten=true})["sessionId"]!.ToString();
                Call("Page.enable",new{});
                frame=Call("Page.getFrameTree",new{})["frameTree"]!["frame"]!["id"]!.ToString();
                Call("Network.enable",new{});
                Call("Network.setCacheDisabled",new {cacheDisabled=true});
                Call("Network.setBypassServiceWorker",new {bypass=true});
                Call("Emulation.setScriptExecutionDisabled",new {value=true});
                Call("Fetch.enable",new {patterns=new[]{new {urlPattern="*",requestStage="Request"}},handleAuthRequests=true});
                token.ThrowIfCancellationRequested();
                var nonce=Guid.NewGuid().ToString("N");
                Visit("p-"+nonce+".example.org");
                if(!await receipt(nonce,token).ConfigureAwait(false))throw new SiteCheckError("测试 Chrome 的查询未到达私人服务器，已停止网站检测。");
                token.ThrowIfCancellationRequested();
                progress("正在检查主站的 HTTPS 握手…");
                Visit(host);
                return answer;
            }
            finally
            {
                try {session=null;Send("Browser.close",new{});}catch{}
                if(!p.WaitForExit(1400)){End(p);p.WaitForExit(1600);}
            }
        }
        finally
        {
            // Only the temporary folder created for this single request.
            dir.Refresh();
            if(dir.Exists && dir.Parent?.FullName==Path.TrimEndingDirectorySeparator(Path.GetTempPath()) &&
                dir.FullName==Path.GetFullPath(dir.FullName) && dir.Name.StartsWith("YinSi-Site-",StringComparison.Ordinal) &&
                !dir.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                for(int i=0;i<8;i++)
                {
                    try{Directory.Delete(dir.FullName,true);break;}
                    catch(Exception e) when(e is IOException or UnauthorizedAccessException)
                    {
                        if(i==7)throw new SiteCheckError("临时检测资料未能清理，请检查系统临时目录。");
                        await Task.Delay(180).ConfigureAwait(false);
                    }
                }
            }
        }
    }

    void Visit(string host)
    {
        answer=null;allowed=false;request="";
        expected=$"https://{host}/robots.txt";
        Call("Page.navigate",new {url=expected});
        if(answer==null)
            Call("Page.getFrameTree",new{}); // drain preceding events even on HTTP errors
        expected="";
    }

    int Send(string method,object parameters)
    {
        int id=++seq;
        var command=new JsonObject {["id"]=id,["method"]=method,["params"]=JsonSerializer.SerializeToNode(parameters)};
        if(session!=null)command["sessionId"]=session;
        byte[] bytes=Encoding.UTF8.GetBytes(command.ToJsonString()+"\0");
        output.Write(bytes); output.Flush();return id;
    }

    JsonNode Receive()
    {
        using var line=new MemoryStream();
        while(true)
        {
            if(offset>=count)
            {
                count=input.Read(buf,0,buf.Length);offset=0;
                if(count<=0)throw new EndOfStreamException();
            }
            int end=Array.IndexOf(buf,(byte)0,offset,count-offset);
            int n=(end<0?count:end)-offset;
            if(line.Length+n>1024*1024)throw new InvalidDataException();
            line.Write(buf,offset,n);offset+=n;
            if(end<0)continue;
            offset++;
            return JsonNode.Parse(line.GetBuffer().AsSpan(0,(int)line.Length))??throw new InvalidDataException();
        }
    }

    JsonNode Call(string name,object parameters)
    {
        var id=Send(name,parameters);
        while(true)
        {
            var msg=Receive();
            if(msg["id"]?.GetValue<int>()==id)
                return msg["result"]??throw new InvalidDataException();
            if(session==null || msg["sessionId"]?.ToString()!=session || msg["params"] is not {} data)continue;
            string? requestId=data["requestId"]?.ToString();
            switch(msg["method"]?.ToString())
            {
                case "Fetch.authRequired":
                    Send("Fetch.continueWithAuth",new {requestId,authChallengeResponse=new {response="CancelAuth"}});
                    break;
                case "Fetch.requestPaused":
                    if(!allowed && expected!="" && data["frameId"]?.ToString()==frame &&
                        data["resourceType"]?.ToString()=="Document" && data["request"]?["url"]?.ToString()==expected &&
                        data["networkId"]?.ToString() is string netId && netId.Length>0)
                    {
                        allowed=true;request=netId;
                        Send("Fetch.continueRequest",new {requestId,method="HEAD"});
                    }
                    else Send("Fetch.failRequest",new {requestId,errorReason="BlockedByClient"});
                    break;
                case "Network.requestWillBeSent":
                    if(data["redirectResponse"] is {} redirect && requestId==request && data["frameId"]?.ToString()==frame)
                        answer??=ReadHandshake(redirect,expected,true);
                    break;
                case "Network.responseReceived":
                    if(requestId==request && data["frameId"]?.ToString()==frame &&
                       data["type"]?.ToString()=="Document" && data["response"] is {} response)
                        answer??=ReadHandshake(response,expected,false);
                    break;
            }
        }
    }

    internal static SiteHandshake? ReadHandshake(JsonNode response,string expected,bool redirect)
    {
        if(response["url"]?.ToString()!=expected || response["securityState"]?.ToString()!="secure" ||
           response["remotePort"]?.GetValue<int>()!=443 || response["fromDiskCache"]?.GetValue<bool>()==true ||
           response["fromServiceWorker"]?.GetValue<bool>()==true || response["fromPrefetchCache"]?.GetValue<bool>()==true ||
           response["securityDetails"] is not {} info || info["protocol"]?.ToString() is not string tls ||
           !(tls.StartsWith("TLS ",StringComparison.Ordinal)||tls=="QUIC"))return null;
        if(!System.Net.IPAddress.TryParse(response["remoteIPAddress"]?.ToString(),out var address) ||
           !SiteAddress.Public(address))return null;
        return new(tls,info["encryptedClientHello"]?.GetValue<bool>(),(int)(response["status"]?.GetValue<double>()??0),redirect);
    }
}
