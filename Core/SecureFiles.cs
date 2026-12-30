using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace VpsVpnApp.Core;

public static class SecureFiles
{
    public static void EnsureDirectory(string directory)
    {
        Directory.CreateDirectory(directory);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { WindowsIdentity.GetCurrent().User!, new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null) })
            acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        new DirectoryInfo(directory).SetAccessControl(acl);
    }

    public static void Write(string path, string text)
    {
        EnsureDirectory(Path.GetDirectoryName(path)!);
        var temporary = path+".tmp";
        File.WriteAllText(temporary,text,new UTF8Encoding(false));
        File.Move(temporary,path,true);
    }

    [StructLayout(LayoutKind.Sequential)] private struct Blob { public int Size; public IntPtr Data; }
    [DllImport("crypt32.dll",SetLastError=true,CharSet=CharSet.Unicode)]
    private static extern bool CryptProtectData(ref Blob input,string? description,IntPtr entropy,IntPtr reserved,IntPtr prompt,int flags,out Blob output);
    [DllImport("crypt32.dll",SetLastError=true,CharSet=CharSet.Unicode)]
    private static extern bool CryptUnprotectData(ref Blob input,IntPtr description,IntPtr entropy,IntPtr reserved,IntPtr prompt,int flags,out Blob output);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    public static byte[] Crypt(byte[] value, bool encrypt)
    {
        var input = new Blob { Size=value.Length, Data=Marshal.AllocHGlobal(value.Length) };
        Marshal.Copy(value,0,input.Data,value.Length);
        Blob output = default;
        try {
            var ok = encrypt ? CryptProtectData(ref input,"PrivateLink node",IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,1,out output)
                : CryptUnprotectData(ref input,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,1,out output);
            if (!ok) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"无法解密节点；请使用导入节点时的 Windows 账户。");
            var result = new byte[output.Size]; Marshal.Copy(output.Data,result,0,result.Length); return result;
        } finally { Marshal.FreeHGlobal(input.Data); if (output.Data!=IntPtr.Zero) LocalFree(output.Data); }
    }
}

public static class ProfileStore
{
    private static string CatalogPath => Path.Combine(AppPaths.Data, "profiles.dpapi");

    internal static void ImportLegacy(string source)
    {
        var info = new FileInfo(source);
        if (info.Length is <= 0 or > 4194304) throw new InvalidDataException();
        var bytes = File.ReadAllBytes(source);
        var profiles = JsonSerializer.Deserialize<List<NodeProfile>>(SecureFiles.Crypt(bytes, false));
        if (profiles is not { Count: > 0 }) throw new InvalidDataException();
        foreach (var item in profiles) item.Validate();
        SecureFiles.EnsureDirectory(AppPaths.Data);
        var temp = Path.Combine(AppPaths.Data, Path.GetRandomFileName());
        try
        {
            File.WriteAllBytes(temp, bytes);
            File.Move(temp, CatalogPath, overwrite: false);
        }
        finally { File.Delete(temp); }
    }

    public static IReadOnlyList<NodeProfile> LoadAll()
    {
        try
        {
            if (!File.Exists(CatalogPath)) return Array.Empty<NodeProfile>();
            var json = Encoding.UTF8.GetString(SecureFiles.Crypt(File.ReadAllBytes(CatalogPath), false));
            var profiles = JsonSerializer.Deserialize<List<NodeProfile>>(json) ?? new List<NodeProfile>();
            foreach (var profile in profiles) profile.Validate();
            return profiles;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException or InvalidDataException or System.ComponentModel.Win32Exception)
        {
            return Array.Empty<NodeProfile>();
        }
    }

    public static void SaveAll(IEnumerable<NodeProfile> profiles)
    {
        // Share links contain case-sensitive passwords and certificate pins.
        var list = profiles.GroupBy(p => p.ToShareUri(), StringComparer.Ordinal).Select(g => g.First()).ToList();
        foreach (var profile in list) profile.Validate();
        var bytes = SecureFiles.Crypt(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(list)), true);
        SecureFiles.EnsureDirectory(AppPaths.Data);
        var temp = CatalogPath + ".tmp";
        File.WriteAllBytes(temp, bytes);
        File.Move(temp, CatalogPath, true);
    }

    public static void Upsert(NodeProfile profile)
    {
        var saved = LoadAll();
        if (saved.Count == 0 && File.Exists(CatalogPath))
            throw new InvalidDataException("已有节点文件无法读取，请先备份。");
        var list = saved.Where(p => !p.ToShareUri().Equals(profile.ToShareUri(), StringComparison.Ordinal)).ToList();
        list.Insert(0, profile);
        SaveAll(list);
    }
}
