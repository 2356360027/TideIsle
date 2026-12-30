package app.tideisle.android;

import android.content.*;
import android.net.*;
import android.graphics.*;
import android.view.View;
import java.util.*;

final class Monitor extends View {
    private static final float[] traffic=new float[60];
    static volatile String rate="",download="—",upload="—",total="0 B";
    static String format(long bytes){
        if(bytes<1024)return bytes+" B";
        if(bytes<1048576)return String.format(Locale.ROOT,"%.1f KiB",bytes/1024.0);
        return String.format(Locale.ROOT,"%.2f MiB",bytes/1048576.0);
    }
    static void reset(){
        sample(0,0);download=upload="—";total="0 B";
    }
    static void record(long sent,long received,long sum,long dt){
        if(dt<=0)return;
        download=format(Math.max(0,received)*1000/dt)+"/s";
        upload=format(Math.max(0,sent)*1000/dt)+"/s";
        total=format(sum);
        sample(sent+received,dt);
    }
    static volatile String quality="";
    static volatile boolean request;
    static synchronized void sample(long bytes,long millis){
        if(millis<=0){Arrays.fill(traffic,0);rate="等待流量";return;}
        System.arraycopy(traffic,1,traffic,0,59);
        traffic[59]=Math.max(0,bytes)*1000f/(1024*millis);
        rate=String.format(Locale.ROOT,"%.1f KiB/s",traffic[59]);
    }
    static synchronized void log(Context c,String text){
        SharedPreferences p=c.getSharedPreferences("history",0);
        String all=android.text.format.DateFormat.format("MM-dd HH:mm:ss",System.currentTimeMillis())+"  "+text+"\n"+p.getString("items","");
        p.edit().putString("items",all.substring(0,Math.min(2600,all.length()))).apply();
    }
    static Network network(Context c){
        ConnectivityManager cm=c.getSystemService(ConnectivityManager.class);
        Network n=cm.getActiveNetwork();
        NetworkCapabilities cap=cm.getNetworkCapabilities(n);
        return cap!=null&&cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)?n:null;
    }
    static String link(Context c){
        NetworkCapabilities cap=c.getSystemService(ConnectivityManager.class).getNetworkCapabilities(network(c));
        return cap==null?"离线":cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?"Wi-Fi":
            cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)?"移动数据":"其他网络";
    }
    Monitor(Context c){super(c);}
    protected void onDraw(Canvas c){
        float[] a; synchronized(Monitor.class){a=traffic.clone();}
        float high=40;for(float v:a)high=Math.max(v,high);
        float w=getWidth(),h=getHeight()-5;
        Paint p=new Paint(1);p.setColor(0xffd6e9e7);
        for(int i=0;i<=3;i++)c.drawLine(0,3+(h-3)*i/3,w,3+(h-3)*i/3,p);
        Path path=new Path();
        for(int i=0;i<a.length;i++){float x=i*w/59,y=h-(h-5)*a[i]/high;if(i==0)path.moveTo(x,y);else path.lineTo(x,y);}
        p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(5);p.setColor(0xff12696a);c.drawPath(path,p);
        path.lineTo(w,h);path.lineTo(0,h);path.close();p.setStyle(Paint.Style.FILL);p.setColor(0x2827ad95);c.drawPath(path,p);
    }
}
