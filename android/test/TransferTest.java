package app.tideisle.android;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import org.json.JSONObject;
public class TransferTest {
    static void reject(byte[] data,String code)throws Exception{
        try{Transfer.decrypt(data,code);throw new AssertionError();}catch(GeneralSecurityException expected){}
    }
    public static void main(String[] args)throws Exception{
        byte[] data=Files.readAllBytes(Paths.get("bin/mock.tide"));
        String code=new String(Files.readAllBytes(Paths.get("bin/mock.code")),StandardCharsets.UTF_8).trim();
        byte[] plain=Transfer.decrypt(data,code);
        JSONObject node=Outbound.read(plain);
        if(!node.getString("server").equals("203.0.113.42")||new String(plain,StandardCharsets.UTF_8).contains("never-export-this"))throw new AssertionError();
        String suffix="@203.0.113.42:443";
        String pin=java.net.URLEncoder.encode(java.util.Base64.getEncoder().encodeToString(new byte[32]),"UTF-8");
        String id=java.util.UUID.randomUUID().toString(),pw=Long.toHexString(new java.security.SecureRandom().nextLong());
        for(String item:new String[]{
            "vless:"+"/"+"/"+id+suffix+"?security=reality&encryption=none&type=tcp&flow=xtls-rprx-vision&sni=example.com&pbk="+new String(new char[43]).replace('\0','A')+"&sid=ab",
            "hysteria2:"+"/"+"/"+pw+suffix+"/?mport=20000-20999&pinSHA256="+pin,
            "tuic:"+"/"+"/"+id+":"+pw+suffix+"/?pinSHA256="+pin+"&alpn=h3&congestion_control=bbr&udp_relay_mode=native&zero_rtt_handshake=0"}){
            try{check(Outbound.read(Share.parse(item)));}catch(Exception ex){throw new AssertionError("share import");}
            try{Share.parse(item+"&insecure=1");throw new AssertionError();}catch(Exception expected){}
        }
        check(node);
        reject(data,(code.startsWith("0")?"1":"0")+code.substring(1));
        data[36]^=1;reject(data,code);
        node.getJSONObject("tls").put("insecure",true);
        try{Outbound.read(node.toString().getBytes(StandardCharsets.UTF_8));throw new AssertionError();}catch(IllegalArgumentException expected){}
        System.out.println("PASS desktop to mobile, VLESS/HY2/TUIC links, core, wrong code, tamper, insecure TLS rejection");
    }
    static void check(JSONObject node)throws Exception{
        for(boolean enabled:new boolean[]{false,true}){
        String config=Outbound.config(node,12345,"offline-test",enabled?new java.io.File("android/assets"):null);
        if(!config.contains("ip_is_private")||config.contains("223.5.5.5")!=enabled||config.contains("geosite-cn")!=enabled||config.contains("geoip-cn")!=enabled)throw new AssertionError("routing");
        Process p=new ProcessBuilder("runtime/sing-box.exe","check","-c","stdin").redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try(java.io.OutputStream stream=p.getOutputStream()){stream.write(config.getBytes(StandardCharsets.UTF_8));}
        if(p.waitFor()!=0)throw new AssertionError("core check");}

    }
}
