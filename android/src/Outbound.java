package app.tideisle.android;

import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.*;

final class Outbound {
    private static void fields(JSONObject ob,String list) throws Exception{
        Set<String> allowed=new HashSet<>(Arrays.asList(list.split(" ")));
        for(Iterator<String> it=ob.keys();it.hasNext();){
            String k=it.next();
            if(!allowed.contains(k))throw new IllegalArgumentException();
            Object value=ob.get(k);
            if(value instanceof JSONObject) {
                switch(k){
                    case "tls":fields((JSONObject)value,"enabled server_name handshake_timeout alpn utls reality certificate_public_key_sha256 insecure");break;
                    case "reality":fields((JSONObject)value,"enabled public_key short_id");break;
                    case "utls":fields((JSONObject)value,"enabled fingerprint");break;
                    case "multiplex":fields((JSONObject)value,"enabled protocol max_connections min_streams padding");break;
                    default:throw new IllegalArgumentException();
                }
            }
        }
    }
    static JSONObject read(byte[] data)throws Exception {
        JSONObject out=new JSONObject(new String(data,StandardCharsets.UTF_8));
        fields(out,"type tag server server_port server_ports hop_interval password uuid flow packet_encoding connect_timeout tcp_fast_open tcp_keep_alive tcp_keep_alive_interval tls congestion_control udp_relay_mode zero_rtt_handshake multiplex");
        String type=out.getString("type"),addr=out.getString("server");
        String[] parts=addr.split("\\.",-1);
        if(parts.length!=4)throw new IllegalArgumentException();
        for(String part:parts)if(!part.matches("0|[1-9][0-9]{0,2}")||Integer.parseInt(part)>255)throw new IllegalArgumentException();
        int a=Integer.parseInt(parts[0]),b=Integer.parseInt(parts[1]);
        if(a==0||a==10||a==127||a>=224||a==169&&b==254||a==172&&b>=16&&b<=31||a==192&&b==168||a==100&&b>=64&&b<=127||a==198&&(b==18||b==19))throw new IllegalArgumentException();
        if(out.getInt("server_port")<1||out.getInt("server_port")>65535)throw new IllegalArgumentException();
        JSONObject tls=out.getJSONObject("tls");
        if(!tls.getBoolean("enabled")||tls.has("insecure")&&!Boolean.FALSE.equals(tls.get("insecure")))throw new IllegalArgumentException();
        if(type.equals("vless")){
            UUID.fromString(out.getString("uuid"));
            if(!tls.getJSONObject("reality").getBoolean("enabled"))throw new IllegalArgumentException();
        }else if(type.equals("tuic")||type.equals("hysteria2")){
            if(out.getString("password").isEmpty()||tls.has("reality"))throw new IllegalArgumentException();
            if(type.equals("tuic"))UUID.fromString(out.getString("uuid"));
        }else throw new IllegalArgumentException();
        out.put("tag","node");return out;
    }
    static String config(JSONObject out,int port,String pass)throws Exception{
        return config(out,port,pass,null);
    }
    static String config(JSONObject out,int port,String pass,java.io.File ruleDir)throws Exception{
        JSONObject user=new JSONObject().put("username","tide").put("password",pass);
        JSONObject inbound=new JSONObject().put("type","mixed").put("listen","127.0.0.1")
            .put("listen_port",port).put("users",new JSONArray().put(user));
        JSONObject dns=new JSONObject().put("type","https").put("tag","secure").put("server","1.1.1.1")
            .put("path","/dns-query").put("detour","node").put("tls",new JSONObject().put("enabled",true).put("server_name","cloudflare-dns.com"));
        JSONObject resolver=new JSONObject().put("servers",new JSONArray().put(dns)).put("final","secure")
            .put("strategy","ipv4_only").put("timeout","5s").put("cache_capacity",2048);
        JSONArray rules=new JSONArray().put(new JSONObject().put("port",53).put("action","hijack-dns"));
        JSONObject route=new JSONObject().put("final","node").put("rules",rules);
        // Keep the two exit probes on the authenticated tunnel even if a rule list changes.
        rules.put(new JSONObject().put("domain",new JSONArray().put("api.ipify.org").put("checkip.amazonaws.com"))
            .put("action","route").put("outbound","node"));
        rules.put(new JSONObject().put("ip_is_private",true).put("action","route").put("outbound","direct"));
        rules.put(new JSONObject().put("ip_cidr",new JSONArray().put("100.64.0.0/10").put("224.0.0.0/4").put("255.255.255.255/32"))
            .put("action","route").put("outbound","direct"));
        JSONObject direct=new JSONObject().put("type","direct").put("tag","direct");
        if(ruleDir!=null){
            JSONArray sets=new JSONArray();
            for(String name:new String[]{"geosite-cn","geosite-noncn","geoip-cn"}){
                sets.put(new JSONObject().put("type","local").put("tag",name).put("format","binary")
                    .put("path",new java.io.File(ruleDir,name+".srs").getAbsolutePath()));
            }
            route.put("rule_set",sets);
            resolver.getJSONArray("servers").put(new JSONObject().put("type","https").put("tag","cn")
                .put("server","223.5.5.5").put("path","/dns-query").put("tls",new JSONObject().put("enabled",true)));
            resolver.put("reverse_mapping",true).put("rules",new JSONArray().put(new JSONObject().put("rule_set","geosite-cn")
                .put("action","route").put("server","cn")));
            direct.put("domain_resolver",new JSONObject().put("server","cn").put("strategy","ipv4_only"));
            rules.put(new JSONObject().put("action","sniff").put("sniffer",new JSONArray().put("http").put("tls").put("quic")).put("timeout","100ms"));
            rules.put(new JSONObject().put("rule_set","geosite-cn").put("action","route").put("outbound","direct"));
            rules.put(new JSONObject().put("rule_set","geosite-noncn").put("action","route").put("outbound","node"));
            rules.put(new JSONObject().put("rule_set","geoip-cn").put("action","route").put("outbound","direct"));
        }
        return new JSONObject().put("dns",resolver).put("log",new JSONObject().put("disabled",true))
            .put("inbounds",new JSONArray().put(inbound)).put("outbounds",new JSONArray().put(out).put(direct))
            .put("route",route).toString();
    }
}
