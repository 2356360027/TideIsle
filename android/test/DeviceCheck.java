package app.tideisle.android;
import android.app.*;
import android.os.Bundle;
import android.view.*;
import android.widget.TextView;
import android.content.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.amnezia.awg.hevtunnel.TProxyService;

public class DeviceCheck extends Instrumentation {
    private int labels=0, clipped=0;
    public void onCreate(Bundle args){super.onCreate(args);start();}
    private void scan(View v){
        if(!v.isShown())return;
        if(v instanceof ViewGroup){
            ViewGroup box=(ViewGroup)v;
            for(int i=0;i<box.getChildCount();i++)scan(box.getChildAt(i));
        }else if(v instanceof TextView){
            TextView label=(TextView)v;
            labels++;
            android.text.Layout l=label.getLayout();
            if(l==null||l.getHeight()>label.getHeight()-label.getCompoundPaddingTop()-label.getCompoundPaddingBottom())clipped++;
            else for(int i=0;i<l.getLineCount();i++)if(l.getEllipsisCount(i)>0)clipped++;
        }
    }
    private byte[] asset(String file)throws Exception{
        try(InputStream input=getContext().getAssets().open(file)){
            ByteArrayOutputStream output=new ByteArrayOutputStream();
            byte[] b=new byte[1024];int n;
            while((n=input.read(b))>0)output.write(b,0,n);
            return output.toByteArray();
        }
    }
    private void screen(Context c,String stage,Bundle result)throws Exception{
        Activity a=startActivitySync(new Intent(c,Home.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        Thread.sleep(800); waitForIdleSync();labels=0;clipped=0;
        runOnMainSync(()->{scan(a.getWindow().getDecorView());a.finish();});
        result.putString(stage,"labels="+labels+" clipped="+clipped);
    }
    public void onStart(){
        Bundle r=new Bundle();String stage="setup";Context c=getTargetContext();
        try{
            if(!c.getPackageName().equals("app.tideisle.offline")||Vault.has(c))throw new IllegalStateException();
            stage="empty";screen(c,stage,r);
            stage="decrypt";
            byte[] data=asset("mock.tide");String code=new String(asset("mock.code"),StandardCharsets.UTF_8).trim();
            byte[] plain=Transfer.decrypt(data,code);
            if(!Outbound.read(plain).getString("server").equals("203.0.113.42"))throw new AssertionError();
            try{Transfer.decrypt(data,(code.startsWith("1")?"0":"1")+code.substring(1));throw new AssertionError();}
            catch(java.security.GeneralSecurityException expected){}
            stage="keystore";Vault.save(c,plain);
            String config=Outbound.config(Vault.load(c),12345,"offline-test");
            r.putString("transfer","PASS wrong code and KeyStore");
            stage="saved";screen(c,stage,r);Vault.clear(c);if(Vault.has(c))throw new AssertionError();
            stage="native";long[] stats=TProxyService.TProxyGetStats();
            r.putInt("nativeCounters",stats.length);
            stage="core";
            File exe=new File(c.getApplicationInfo().nativeLibraryDir,"libtidecore.so");
            ProcessBuilder pb=new ProcessBuilder(exe.getAbsolutePath(),"check","-c","stdin");
            pb.directory(c.getCacheDir());pb.redirectErrorStream(true);pb.redirectOutput(new File("/dev/null"));
            Process p=pb.start();
            try(OutputStream stream=p.getOutputStream()){stream.write(config.getBytes(StandardCharsets.UTF_8));}
            if(!p.waitFor(8,TimeUnit.SECONDS)){p.destroyForcibly();throw new IOException();}
            r.putInt("core",p.exitValue());
            if(p.exitValue()!=0)throw new AssertionError();
            finish(RESULT_OK_CODE,r);
        }catch(Throwable e){r.putString("failed",stage+" "+e.getClass().getSimpleName());finish(1,r);}
    }
    static final int RESULT_OK_CODE=-1;
}
