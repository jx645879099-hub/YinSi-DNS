using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace YinSi;

// User preferences never replace the existing pairing. The service needs
// its own protected copy because it runs as LocalService, outside the UI.
internal sealed record RelayPolicy(DohEndpoint Primary, bool Cache = true,
    LanRule? Local = null, DohEndpoint? Backup = null)
{
    sealed record Document(int Version, byte[]? Primary, bool Cache, LanRule? Local, byte[]? Backup);
    static string Store => Path.Combine(DohEndpoint.DirectoryPath,"routes.bin");
    internal string Stamp
    {
        get
        {
            byte[] raw=Pack();
            try{return Convert.ToHexString(SHA256.HashData(raw));}
            finally{CryptographicOperations.ZeroMemory(raw);}
        }
    }
    internal void Validate()
    {
        if(Backup!=null && Backup.Ip==Primary.Ip && Backup.Port==Primary.Port && Backup.Host==Primary.Host)
            throw new ArgumentException("备用服务器应与主服务器不同。");
        if(Local!=null)
        {
            using var test=new LanDns(Local);
        }
    }
    internal byte[] Pack(bool includePrimary=true)
    {
        Validate();
        return JsonSerializer.SerializeToUtf8Bytes(new Document(1,includePrimary?Primary.Pack():null,
                                                               Cache,Local,Backup?.Pack()));
    }
    internal static RelayPolicy Unpack(byte[] raw,DohEndpoint? primary=null)
    {
        if(raw.Length is 0 or >32768)throw new InvalidDataException();
        if(primary==null && raw[0]!='{')return new(DohEndpoint.Unpack(raw)); // previous service format
        var doc=JsonSerializer.Deserialize<Document>(raw);
        if(doc?.Version!=1 || (doc.Primary==null)!=(primary!=null))throw new InvalidDataException();
        var policy=new RelayPolicy(primary??DohEndpoint.Unpack(doc.Primary!),doc.Cache,doc.Local,
            doc.Backup==null?null:DohEndpoint.Unpack(doc.Backup));
        policy.Validate();
        return policy;
    }
    internal static RelayPolicy Load()
    {
        var primary=DohEndpoint.Load();
        byte[] encrypted;
        try {encrypted=File.ReadAllBytes(Store);}
        catch(FileNotFoundException){return new(primary);}
        var raw=ProtectedData.Unprotect(encrypted,null,DataProtectionScope.CurrentUser);
        try{return Unpack(raw,primary);}
        finally{CryptographicOperations.ZeroMemory(raw);}
    }
    internal void Save()
    {
        var raw=Pack(false);
        try{DohEndpoint.ProtectUserFile(Store,raw);}
        finally{CryptographicOperations.ZeroMemory(raw);}
    }
}
