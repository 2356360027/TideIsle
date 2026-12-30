package app.tideisle.android;
import java.net.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import org.json.*;

// Only the explicit formats emitted by the desktop client are supported.
final class Share {
    private static String decode(String s)throws Exception{return URLDecoder.decode(s.replace("+","%2B"),"UTF-8");}
    private static void require(boolean ok){if(!ok)throw new IllegalArgumentException();}
    static byte[] parse(String value)throws Exception{
        require(value.length()<=8192);
        URI u=new URI(value.trim());
        String type=u.getScheme().toLowerCase(Locale.ROOT);
        require(Arrays.asList("vless","tuic","hysteria2").contains(type)&&u.getHost()!=null&&u.getRawUserInfo()!=null);
        require(u.getPath().isEmpty()||u.getPath().equals("/"));
        Map<String,String> q=new HashMap<>();
        if(u.getRawQuery()!=null)for(String pair:u.getRawQuery().split("&")){
            String[] kv=pair.split("=",2);require(kv.length==2&&q.put(kv[0],decode(kv[1]))==null);
        }
        String user=decode(u.getRawUserInfo());
        JSONObject tls=new JSONObject().put("enabled",true).put("server_name",q.getOrDefault("sni",u.getHost()));
        q.remove("sni");
        JSONObject o=new JSONObject().put("type",type).put("server",u.getHost()).put("server_port",u.getPort()).put("tls",tls);
        if(type.equals("vless")){
            require("reality".equals(q.remove("security"))&&"tcp".equals(q.remove("type"))&&"none".equals(q.remove("encryption")));
            String pk=q.remove("pbk"),sid=q.remove("sid");
            require(pk!=null&&pk.matches("[a-zA-Z0-9_-]{43}")&&sid!=null&&sid.matches("([a-fA-F0-9]{2}){0,8}"));
            tls.put("utls",new JSONObject().put("enabled",true).put("fingerprint","chrome"));
            tls.put("reality",new JSONObject().put("enabled",true).put("public_key",pk).put("short_id",sid));
            o.put("uuid",UUID.fromString(user).toString());
            if("smux".equals(q.get("multiplex"))){
                q.remove("multiplex");
                o.put("multiplex",new JSONObject().put("enabled",true).put("protocol","h2mux").put("max_connections",8).put("min_streams",1).put("padding",true));
            }else{
                require("xtls-rprx-vision".equals(q.remove("flow")));o.put("flow","xtls-rprx-vision").put("packet_encoding","xudp");
            }
        }else{
            String pin=q.remove("pinSHA256");
            if(pin!=null){require(Base64.getDecoder().decode(pin).length==32);tls.put("certificate_public_key_sha256",pin);}
            else require(!u.getHost().equals(tls.getString("server_name")));
            if(type.equals("tuic")){
                String[] parts=user.split(":",2);require(parts.length==2);
                require("bbr".equals(q.remove("congestion_control"))&&"native".equals(q.remove("udp_relay_mode"))&&"0".equals(q.remove("zero_rtt_handshake"))&&"h3".equals(q.remove("alpn")));
                tls.put("alpn",new JSONArray().put("h3"));o.put("uuid",UUID.fromString(parts[0]).toString()).put("password",parts[1])
                  .put("congestion_control","bbr").put("udp_relay_mode","native").put("zero_rtt_handshake",false);
            }else{
                o.put("password",user);
                if(q.containsKey("mport")){
                    JSONArray ranges=new JSONArray();
                    for(String range:q.remove("mport").split(",")){
                        String[] ends=range.split("-",-1);require(ends.length<=2&&ranges.length()<16);
                        int lo=Integer.parseInt(ends[0]),hi=Integer.parseInt(ends[ends.length-1]);
                        require(lo>0&&lo<=hi&&hi<=65535);ranges.put(lo+":"+hi);
                    }
                    o.put("server_ports",ranges).put("hop_interval","30s");
                }
            }
        }
        require(q.isEmpty());
        byte[] raw=o.toString().getBytes(StandardCharsets.UTF_8);Outbound.read(raw);return raw;
    }
}
