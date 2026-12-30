package app.tideisle.android;

import android.app.*;
import android.net.VpnService;
import android.content.*;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Base64;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import javax.net.ssl.*;
import org.json.JSONObject;
import org.amnezia.awg.hevtunnel.TProxyService;

public final class Tunnel extends VpnService {
    static final String STOP="app.tideisle.android.STOP";
    static volatile boolean running=false,up=false;
    static volatile String status="尚未连接",detail="";
    static volatile long since;
    private volatile boolean quit;
    private volatile Process process;
    private volatile Thread thread;
    private volatile Socket probe;
    private final android.os.Handler main=new android.os.Handler(android.os.Looper.getMainLooper());
    private final Object statsLock=new Object();
    private long previousTime,tx,rx;
    private String lastLabel="";
    private volatile boolean sampling;
    private int lastId;
    static boolean allowed(Context c){
        NotificationManager m=c.getSystemService(NotificationManager.class);
        NotificationChannel ch=m.getNotificationChannel("vpn");
        return m.areNotificationsEnabled()&&(ch==null||ch.getImportance()!=NotificationManager.IMPORTANCE_NONE);
    }
    private void state(String s){
        if(quit||status.equals(s))return;
        status=s;Monitor.log(this,s);
        main.post(()->refresh(true));
    }
    private String subtitle(){
        if(!up)return "正在验证节点，点此返回汐屿";
        if(status.equals("等待网络恢复"))return "隧道保留中 · 联网后自动复核";
        return "↓ "+Monitor.download+"     ↑ "+Monitor.upload;
    }
    private Notification note(){
        PendingIntent open=PendingIntent.getActivity(this,1,new Intent(this,Home.class)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP),PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop=PendingIntent.getService(this,2,new Intent(this,Tunnel.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b=new Notification.Builder(this,"vpn").setSmallIcon(R.drawable.ic_vpn)
            .setColor(0xff12696a).setContentTitle(status+"  ·  "+Monitor.link(this)+(smart(this)?" · 分流":" · 全局")).setContentText(subtitle())
            .setContentIntent(open).setCategory(Notification.CATEGORY_SERVICE).setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE).setOngoing(true).setShowWhen(up)
            .addAction(new Notification.Action.Builder(null,up?"断开连接":"取消连接",stop).build());
        if(up)b.setUsesChronometer(true).setWhen(System.currentTimeMillis()-(SystemClock.elapsedRealtime()-since));
        if(android.os.Build.VERSION.SDK_INT>=31)b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        return b.build();
    }
    private void refresh(boolean force){
        if(!running||quit)return;
        try{
            String label=status+subtitle()+Monitor.link(this);
            if(!force&&label.equals(lastLabel))return;
            getSystemService(NotificationManager.class).notify(7,note());
            lastLabel=label;
        }catch(RuntimeException ignored){}
    }
    // Service-owned timer stays independent of both the Activity and slow HTTPS probes.
    private final Runnable meter=new Runnable(){public void run(){
        synchronized(statsLock){
            if(!sampling||quit)return;
            long[] c=TProxyService.TProxyGetStats();
            long now=SystemClock.elapsedRealtime();
            if(c!=null&&c.length>=4){
                Monitor.record(c[1]-tx,c[3]-rx,c[1]+c[3],now-previousTime);
                previousTime=now;tx=c[1];rx=c[3];
            }
        }
        refresh(false);
        main.postDelayed(this,1000);
    }};
    @Override public int onStartCommand(Intent intent,int flags,int id){
        lastId=id;
        if(intent!=null&&STOP.equals(intent.getAction())){
            cancel();if(!running)stopSelfResult(id);return START_NOT_STICKY;
        }
        if(running)return quit?START_NOT_STICKY:START_STICKY;
        if(!Vault.has(this)||VpnService.prepare(this)!=null){status="请先选择节点并授权 VPN";stopSelfResult(id);return START_NOT_STICKY;}
        quit=false;up=false;status=intent==null?"正在恢复连接":"正在验证出口";detail="";Monitor.log(this,status);
        Monitor.reset();Monitor.quality="";Monitor.request=false;
        try{
            NotificationChannel channel=new NotificationChannel("vpn","VPN 状态与实时速率",NotificationManager.IMPORTANCE_LOW);
            channel.setShowBadge(false);channel.setDescription("连接期间显示上下行速率与断开按钮");
            getSystemService(NotificationManager.class).createNotificationChannel(channel);
            startForeground(7,note());
        }catch(Exception ex){status="无法启动前台服务，请检查系统权限";stopSelfResult(id);return START_NOT_STICKY;}
        running=true;
        thread=new Thread(this::runTunnel,"tide-session");thread.start();
        return START_STICKY;
    }
    private void cancel(){
        quit=true;
        Thread t=thread;if(t!=null)t.interrupt();
        Process p=process;if(p!=null)p.destroy();
        Socket s=probe;if(s!=null)try{s.close();}catch(IOException ignored){}
    }
    @Override public void onRevoke(){cancel();}
    @Override public void onDestroy(){cancel();super.onDestroy();}
    private void check()throws Exception{
        if(quit||Thread.currentThread().isInterrupted())throw new InterruptedException();
        if(process!=null&&!process.isAlive())throw new IOException();
    }
    private static String line(InputStream in)throws Exception{
        ByteArrayOutputStream b=new ByteArrayOutputStream();
        while(b.size()<4096){int v=in.read();if(v<0)throw new EOFException();if(v==10)return b.toString("US-ASCII").trim();b.write(v);}
        throw new IOException();
    }
    // Authenticate the loopback CONNECT request before sending any external probe.
    private long verify(int port,String password,String expected,String host)throws Exception{
        long start=SystemClock.elapsedRealtime();
        try(Socket s=new Socket(Proxy.NO_PROXY)){
            probe=s;s.connect(new InetSocketAddress("127.0.0.1",port),1500);s.setSoTimeout(6500);
            String auth=Base64.encodeToString(("tide:"+password).getBytes(StandardCharsets.US_ASCII),Base64.NO_WRAP);
            s.getOutputStream().write(("CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            InputStream in=s.getInputStream();
            if(!line(in).contains(" 200 "))throw new IOException();
            for(int i=0;!line(in).isEmpty();i++)if(i>32)throw new IOException();
            try(SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(s,host,443,true)){
                SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");tls.setSSLParameters(params);
                tls.setSoTimeout(6500);tls.startHandshake();
                tls.getOutputStream().write(("GET / HTTP/1.0\r\nHost: "+host+"\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                InputStream input=tls.getInputStream();if(!line(input).contains(" 200 "))throw new IOException();
                boolean chunk=false;
                for(int i=0;i<48;i++){String h=line(input);if(h.isEmpty())break;if(h.toLowerCase(java.util.Locale.ROOT).contains("transfer-encoding: chunked"))chunk=true;}
                if(chunk)line(input);
                StringBuilder b=new StringBuilder();
                while(b.length()<64){int v=input.read();if(v<0||v==10||v==13)break;b.append((char)v);}
                String address=b.toString().trim();
                if(!address.matches("[0-9.]{7,15}"))throw new IOException();
                if(!expected.equals(address))throw new SecurityException();
                return SystemClock.elapsedRealtime()-start;
            }
        }finally{probe=null;}
    }
    static boolean smart(Context c){return c.getSharedPreferences("options",0).getBoolean("smartRouting",false);}
    private File rules()throws IOException{
        File dir=new File(getFilesDir(),"routing");
        if(!dir.isDirectory()&&!dir.mkdir())throw new IOException();
        for(String file:new String[]{"geosite-cn.srs","geosite-noncn.srs","geoip-cn.srs"}){
            try(InputStream input=getAssets().open(file);OutputStream out=new FileOutputStream(new File(dir,file))){
                byte[] buffer=new byte[16384];
                for(int n;(n=input.read(buffer))!=-1;)out.write(buffer,0,n);
            }
        }
        return dir;
    }
    private void runTunnel(){
        ParcelFileDescriptor tun=null;
        boolean started=false;
        File yaml=new File(getCacheDir(),"relay.yml");
        String failure="节点不可用，请检查网络或重新导入";
        try{
            JSONObject out=Vault.load(this);
            int port;
            try(ServerSocket reservation=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){port=reservation.getLocalPort();}
            String pass=UUID.randomUUID().toString().replace("-","");
            failure="加载分流规则失败，请重新安装完整 APK";
            String config=Outbound.config(out,port,pass,smart(this)?rules():null);
            check();
            failure="核心启动失败，请检查手机架构与节点版本";
            File exe=new File(getApplicationInfo().nativeLibraryDir,"libtidecore.so");
            ProcessBuilder pb=new ProcessBuilder(exe.getAbsolutePath(),"run","-c","stdin");
            pb.directory(getCacheDir());pb.redirectErrorStream(true);pb.redirectOutput(new File("/dev/null"));
            process=pb.start();
            try(OutputStream stdin=process.getOutputStream()){stdin.write(config.getBytes(StandardCharsets.UTF_8));}
            for(int i=0;i<50;i++){
                check();
                try(Socket test=new Socket(Proxy.NO_PROXY)){
                    test.connect(new InetSocketAddress("127.0.0.1",port),150);break;
                }catch(IOException ex){if(i==49)throw ex;Thread.sleep(120);}
            }
            failure="无法确认出口，请检查网络或换节点";
            long elapsed;
            try{elapsed=verify(port,pass,out.getString("server"),"api.ipify.org");}
            catch(IOException e){check();elapsed=verify(port,pass,out.getString("server"),"checkip.amazonaws.com");}
            check();
            failure="未建立安卓隧道，请确认 VPN 权限";
            Builder builder=new Builder().setSession("汐屿").setMtu(1400).addAddress("10.91.0.2",32)
                .addDnsServer("1.1.1.1").addRoute("0.0.0.0",0).addDisallowedApplication(getPackageName());
            tun=builder.establish();if(tun==null)throw new IOException();
            String content="tunnel:\n  mtu: 1400\n  ipv4: 10.91.0.2\nsocks5:\n  address: 127.0.0.1\n  port: "+port+"\n  udp: 'udp'\n  username: 'tide'\n  password: '"+pass+"'\nmisc:\n  log-level: error\n";
            try(FileOutputStream f=new FileOutputStream(yaml)){f.write(content.getBytes(StandardCharsets.UTF_8));}
            check();
            TProxyService.TProxyStartService(yaml.getAbsolutePath(),tun.getFd());
            started=true;Thread.sleep(350);check();
            since=SystemClock.elapsedRealtime();previousTime=since;tx=rx=0;
            synchronized(statsLock){sampling=true;up=true;}
            main.postDelayed(meter,1000);state("已连接");
            android.net.Network previous=Monitor.network(this);
            long last=since,prior=0,next=since+60000;
            int retry=0;
            failure="核心停止，请检查网络后重连";
            while(!quit){
                check();
                long now=SystemClock.elapsedRealtime();
                android.net.Network link=Monitor.network(this);
                if(link==null){
                    state("等待网络恢复");previous=null;next=0;Monitor.quality="离线 · 保留隧道，恢复后自动重试";
                }else{
                    if(!link.equals(previous)){
                        previous=link;next=0;retry=0;state("网络切换 · 重新验证");
                        setUnderlyingNetworks(new android.net.Network[]{link});
                    }
                    boolean manual=Monitor.request;
                    if(manual||now>=next){
                        Monitor.request=false;Monitor.quality="正在核对代理出口…";
                        long a=-1,b=-1;
                        try{a=verify(port,pass,out.getString("server"),"api.ipify.org");}catch(IOException ignored){}
                        check();
                        if(manual||a<0)try{b=verify(port,pass,out.getString("server"),"checkip.amazonaws.com");}catch(IOException ignored){}
                        check();
                        if(a>=0||b>=0){
                            elapsed=a>=0?a:b;retry=0;next=SystemClock.elapsedRealtime()+60000;
                            state("已连接");
                            Monitor.quality=(a>=0&&b>=0?"双源一致":"单源匹配")+" · ipify "+(a<0?"—":a+" ms")+(manual||a<0?" · Amazon "+(b<0?"—":b+" ms"):"");
                        }else{
                            state("连接异常 · 自动重试");Monitor.quality="未收到有效响应，请检查网络或切换节点";
                            next=SystemClock.elapsedRealtime()+Math.min(30000,2000L<<Math.min(retry++,4));
                        }
                    }
                }
                detail="出口验证 "+elapsed+" ms  ·  "+out.getString("type").toUpperCase(java.util.Locale.ROOT);
                Thread.sleep(1000);
            }
        }catch(SecurityException ex){failure="出口或授权异常，已停止";}
        catch(Exception|LinkageError ex){ /* Do not record core output or credentials. */ }
        finally{
            synchronized(statsLock){sampling=false;up=false;}
            main.removeCallbacks(meter);
            if(started)try{TProxyService.TProxyStopService();}catch(LinkageError|RuntimeException ignored){}
            if(tun!=null)try{tun.close();}catch(IOException ignored){}
            if(process!=null)process.destroyForcibly();
            yaml.delete();detail="";status=quit?"已断开":failure;
            Monitor.log(this,status);Monitor.request=false;Monitor.quality="";
            main.post(()->{
                running=false;
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelfResult(lastId);
            });
        }
    }
}
