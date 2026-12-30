package app.tideisle.android;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import org.json.*;

// Exercise real routing with two isolated loopback HTTP proxies. No external destinations are dialed.
public final class RouteChecks {
    static ServerSocket listen()throws Exception{
        return new ServerSocket(0,8,InetAddress.getByName("127.0.0.1"));
    }
    static JSONObject target(String tag,ServerSocket out)throws Exception{
        return new JSONObject().put("type","http").put("tag",tag).put("server","127.0.0.1").put("server_port",out.getLocalPort());
    }
    static void test(int port,String host,ServerSocket want,ServerSocket wrong)throws Exception{
        try(Socket s=new Socket("127.0.0.1",port)){
            String req="CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\n\r\n";
            s.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().flush();
            want.setSoTimeout(2500);
            try(Socket accept=want.accept()){
                accept.setSoTimeout(2000);
                if(accept.getInputStream().read()!='C')throw new AssertionError("invalid test proxy handshake");
                accept.getOutputStream().write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            }catch(SocketTimeoutException e){throw new AssertionError("missing expected outbound for "+host);}
            wrong.setSoTimeout(60);
            try(Socket unexpected=wrong.accept()){throw new AssertionError("unexpected outbound for "+host);}
            catch(SocketTimeoutException expected){}
        }
    }
    public static void main(String[] args)throws Exception{
        for(boolean smart:new boolean[]{false,true}){
            try(ServerSocket direct=listen();ServerSocket node=listen()){
                int port;try(ServerSocket temp=listen()){port=temp.getLocalPort();}
                JSONObject cfg=new JSONObject(Outbound.config(new JSONObject(),port,"unused",smart?new File("android/assets"):null));
                cfg.getJSONArray("inbounds").getJSONObject(0).remove("users");
                cfg.put("outbounds",new JSONArray().put(target("node",node)).put(target("direct",direct)));
                Process proc=new ProcessBuilder("runtime/sing-box.exe","run","-c","stdin").redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
                try{
                    try(OutputStream os=proc.getOutputStream()){os.write(cfg.toString().getBytes(StandardCharsets.UTF_8));}
                    for(int i=0;i<80;i++){
                        if(!proc.isAlive())throw new IOException("test core startup failed");
                        try(Socket check=new Socket("127.0.0.1",port)){break;}catch(IOException e){Thread.sleep(50);}
                    }
                    for(String host:new String[]{"www.baidu.com","www.qq.com","223.5.5.5"})test(port,host,smart?direct:node,smart?node:direct);
                    for(String host:new String[]{"www.google.com","1.1.1.1","api.ipify.org","checkip.amazonaws.com"})test(port,host,node,direct);
                    for(String host:new String[]{"192.168.1.1","10.0.0.1","172.16.0.1"})test(port,host,direct,node);
                    System.out.println("PASS routing smart="+smart+" 10 isolated destinations");
                }finally{proc.destroyForcibly();proc.waitFor();}
            }
        }
    }
}
