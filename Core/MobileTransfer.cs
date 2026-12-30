using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace VpsVpnApp.Core;

internal static class MobileTransfer
{
    internal static (byte[] File,string Code) Create(NodeProfile node)
    {
        node.Validate();
        if(node.TlsInsecure || !ServerSetup.ValidAddress(node.Server))throw new SetupIssue("仅支持已验证的 IPv4 节点，请先检查 TLS 配置。");
        var outbound=ConfigFactory.CreateOutbound(node);
        if(node.IsVless)NetworkTuning.SetTransport(outbound,node.Multiplex);
        var clear=Encoding.UTF8.GetBytes(outbound.ToJsonString());
        var code=Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        var salt=RandomNumberGenerator.GetBytes(16);
        var iv=RandomNumberGenerator.GetBytes(12);
        var key=Rfc2898DeriveBytes.Pbkdf2(code,salt,210000,HashAlgorithmName.SHA256,32);
        try
        {
            using var aes=new AesGcm(key,16);
            var enc=new byte[clear.Length];
            var tag=new byte[16];
            aes.Encrypt(iv,clear,enc,tag,"TIDE1"u8);
            return ([.."TIDE1"u8.ToArray(),..salt,..iv,..enc,..tag],code);
        }
        finally{CryptographicOperations.ZeroMemory(key);CryptographicOperations.ZeroMemory(clear);}
    }
}
