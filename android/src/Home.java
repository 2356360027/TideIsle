package app.tideisle.android;

import android.app.*;
import android.os.*;
import android.content.*;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.net.*;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.util.*;

public final class Home extends Activity {
    private final Handler handler=new Handler(Looper.getMainLooper());
    private final int navy=0xff162c44,teal=0xff12696a,pale=0xff8ee3d0,muted=0xff486372;
    private TextView state,note,help;
    private Button connect,choose,remove,slots,probe,link;
    private void importLink(){
        EditText input=new EditText(this);input.setSingleLine(true);input.setHint("粘贴汐屿分享链接");input.setInputType(129);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        AlertDialog d=new AlertDialog.Builder(this).setTitle(Vault.has(this)?"确认替换当前节点？":"导入节点链接")
            .setMessage("仅使用自己信任的汐屿链接。链接包含连接凭据，使用后请清理剪贴板。")
            .setView(input).setNegativeButton("取消",null).setPositiveButton("保存",null).create();
        d.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);d.show();
        d.getButton(-1).setOnClickListener(v->{
            if(busy||Tunnel.running)return;
            String value=input.getText().toString().trim();input.setText("");busy=true;render();d.setCancelable(false);
            d.getButton(-1).setEnabled(false);d.getButton(-2).setEnabled(false);
            new Thread(()->{
                boolean done=false;
                try{
                    byte[] raw=Share.parse(value);
                    try{Vault.save(this,raw);done=true;}finally{Arrays.fill(raw,(byte)0);}
                }catch(Exception ignored){}
                final boolean ok=done;
                runOnUiThread(()->{
                    busy=false;if(isFinishing()||isDestroyed())return;
                    if(ok){Tunnel.status="节点已导入";d.dismiss();showPage(0);toast("已保存，请清理剪贴板");}
                    else{d.setCancelable(true);d.getButton(-1).setEnabled(true);d.getButton(-2).setEnabled(true);
                        input.setError("请使用完整的汐屿 VLESS、Hysteria2 或 TUIC 链接");}
                    render();
                });
            },"link-import").start();
        });
    }
    private Monitor chart;
    private TextView traffic,report;
    private void selectSlot(){
        String[] list=new String[5];
        for(int i=0;i<5;i++)list[i]="节点 "+(i+1)+(Vault.at(this,i).contains("sealed")?"  ·  已保存":"  ·  空位");
        new AlertDialog.Builder(this).setTitle("选择节点或添加到空位").setSingleChoiceItems(list,Vault.slot(this),(d,i)->{
            if(!Tunnel.running&&!busy){Vault.select(this,i);Tunnel.status="尚未连接";showPage(Vault.has(this)?0:1);}d.dismiss();
        }).show();
    }
    private void diagnose(){
        new Thread(()->{
            String result="当前网络  ·  "+Monitor.link(this)+"\n";
            result+=new File(getApplicationInfo().nativeLibraryDir,"libtidecore.so").canExecute()?"核心可执行":"核心缺失，请重新安装";
            try{String type=Vault.load(this).getString("type");result+="\n节点解密与格式校验通过  ·  "+type.toUpperCase(Locale.ROOT);}
            catch(Exception ex){result+="\n请选择已保存的节点或重新导入";}
            result+="\n"+(Tunnel.up?"点击 IP 质量检测进一步核对出口":"尚未建立隧道。请核对系统 VPN 授权。");
            final String message=result;
            runOnUiThread(()->{if(!isFinishing()&&!isDestroyed())new AlertDialog.Builder(this).setTitle("一键诊断").setMessage(message).setPositiveButton("完成",null).show();});
        }).start();
    }
    private boolean busy=false;
    private int px(int dp){return Math.round(getResources().getDisplayMetrics().density*dp);}
    private GradientDrawable fill(int color,int radius){
        GradientDrawable d=new GradientDrawable();d.setCornerRadius(px(radius));d.setColor(color);return d;
    }
    private LinearLayout card(LinearLayout root,int color){
        LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);
        box.setBackground(fill(color,20));box.setPadding(px(19),px(18),px(19),px(18));
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.bottomMargin=px(16);root.addView(box,p);return box;
    }
    private TextView label(LinearLayout box,String text,int size,int color,boolean bold){
        TextView v=new TextView(this);v.setText(text);v.setTextColor(color);v.setTextSize(size);
        if(bold)v.setTypeface(Typeface.DEFAULT_BOLD);
        v.setLineSpacing(px(3),1);v.setPadding(0,px(4),0,px(7));box.addView(v);return v;
    }
    private Button action(LinearLayout box,String text,int bg,int fg,View.OnClickListener click){
        Button b=new Button(this);b.setText(text);b.setTextColor(fg);b.setAllCaps(false);b.setTextSize(16);
        b.setMinHeight(px(50));b.setPadding(px(8),px(9),px(8),px(9));b.setBackground(fill(bg,14));b.setOnClickListener(click);
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.topMargin=px(10);box.addView(b,p);return b;
    }
    private final Button[] tabs=new Button[3];
    private final LinearLayout[] pages=new LinearLayout[3];
    private int pageIndex;
    private ScrollView scroll;
    private LinearLayout stats;
    private Button permissions,reminder;
    private Switch smart;
    private TextView policy;
    private void routingLabel(){
        policy.setText((smart.isChecked()?"国内网站和局域网直连，其他流量走 VPN。":"公网流量走 VPN，局域网仍直连。")+
            (Tunnel.running?"断开后可切换。":""));
    }
    private TextView route,down,up,background;
    private boolean startAfterPermission;
    private void showPage(int i){
        pageIndex=i;
        for(int k=0;k<3;k++){
            pages[k].setVisibility(i==k?View.VISIBLE:View.GONE);
            tabs[k].setTextColor(i==k?teal:muted);
            tabs[k].setTypeface(Typeface.DEFAULT,i==k?Typeface.BOLD:Typeface.NORMAL);
            tabs[k].setBackground(fill(i==k?0xffd9f4eb:Color.WHITE,16));
            tabs[k].setSelected(i==k);
        }
        scroll.scrollTo(0,0);
        render();
    }
    private void notificationSetup(boolean connecting){
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED
            &&(!getPreferences(0).getBoolean("asked",false)||shouldShowRequestPermissionRationale(android.Manifest.permission.POST_NOTIFICATIONS))){
            startAfterPermission=connecting;
            getPreferences(0).edit().putBoolean("asked",true).apply();
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},23);
        }else if(connecting)authorize();
        else{
            Intent settings=new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE,getPackageName());
            try{startActivity(settings);}catch(Exception ignored){toast("请前往设置 → 应用 → 汐屿 → 通知");}
        }
    }
    @Override public void onRequestPermissionsResult(int code,String[] names,int[] results){
        super.onRequestPermissionsResult(code,names,results);
        if(code!=23)return;
        if(!Tunnel.allowed(this))toast("通知未开启，仍可在首页断开连接");
        if(startAfterPermission){startAfterPermission=false;authorize();}
    }
    @Override protected void onSaveInstanceState(Bundle b){
        b.putInt("page",pageIndex);b.putBoolean("continue",startAfterPermission);super.onSaveInstanceState(b);
    }
    @Override public void onCreate(Bundle saved){
        super.onCreate(saved);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout shell=new LinearLayout(this);shell.setOrientation(LinearLayout.VERTICAL);shell.setBackgroundColor(0xfff1f6f6);
        shell.setOnApplyWindowInsetsListener((v,i)->{v.setPadding(i.getSystemWindowInsetLeft(),i.getSystemWindowInsetTop(),i.getSystemWindowInsetRight(),i.getSystemWindowInsetBottom());return i;});
        TextView brand=label(shell,"汐屿   TideIsle",20,navy,true);
        android.graphics.drawable.Drawable logo=getDrawable(R.drawable.tide);logo.setBounds(0,0,px(32),px(32));
        brand.setCompoundDrawables(logo,null,null,null);brand.setCompoundDrawablePadding(px(9));brand.setPadding(px(20),px(12),px(20),px(12));
        scroll=new ScrollView(this);shell.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout content=new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(px(16),px(2),px(16),px(12));scroll.addView(content);
        LinearLayout nav=new LinearLayout(this);nav.setBackgroundColor(Color.WHITE);nav.setPadding(px(10),px(7),px(10),px(7));shell.addView(nav);
        for(int i=0;i<3;i++){
            final int tab=i;
            pages[i]=new LinearLayout(this);pages[i].setOrientation(LinearLayout.VERTICAL);content.addView(pages[i]);
            tabs[i]=action(nav,new String[]{"连接","节点","工具"}[i],Color.WHITE,teal,v->showPage(tab));
            tabs[i].setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));
        }
        LinearLayout top=card(pages[0],navy);
        GradientDrawable sea=new GradientDrawable(GradientDrawable.Orientation.TL_BR,new int[]{0xff142c44,0xff13565c});
        sea.setCornerRadius(px(22));top.setBackground(sea);
        route=label(top,"",14,pale,true);
        state=label(top,"尚未连接",26,Color.WHITE,true);
        note=label(top,"",14,0xffd6eae9,false);
        connect=action(top,"一键连接",pale,navy,v->requestConnect());
        reminder=action(pages[0],"开启通知 · 后台查看网速与断开",0xfffdeaca,0xff774815,v->notificationSetup(false));
        LinearLayout.LayoutParams hint=(LinearLayout.LayoutParams)reminder.getLayoutParams();hint.topMargin=0;hint.bottomMargin=px(14);
        LinearLayout routing=card(pages[0],Color.WHITE);
        smart=new Switch(this);smart.setText("智能分流");smart.setTextColor(navy);smart.setTextSize(17);
        smart.setTypeface(Typeface.DEFAULT_BOLD);smart.setMinHeight(px(44));smart.setChecked(Tunnel.smart(this));
        smart.setSwitchPadding(px(12));routing.addView(smart,new LinearLayout.LayoutParams(-1,-2));
        policy=label(routing,"",14,muted,false);
        smart.setOnCheckedChangeListener((b,checked)->{
            if(Tunnel.running){b.setChecked(Tunnel.smart(this));return;}
            getSharedPreferences("options",0).edit().putBoolean("smartRouting",checked).apply();
            routingLabel();
        });
        stats=card(pages[0],Color.WHITE);
        LinearLayout row=new LinearLayout(this);stats.addView(row);
        for(int i=0;i<2;i++){
            LinearLayout col=new LinearLayout(this);col.setOrientation(LinearLayout.VERTICAL);row.addView(col,new LinearLayout.LayoutParams(0,-2,1));
            label(col,i==0?"↓  下载":"↑  上传",13,muted,true);
            TextView metric=label(col,"—",19,i==0?teal:0xff80501e,true);
            metric.setAutoSizeTextTypeUniformWithConfiguration(12,19,1,android.util.TypedValue.COMPLEX_UNIT_SP);
            metric.setMaxLines(1);metric.setMinHeight(px(40));
            if(i==0)down=metric;else up=metric;
        }
        chart=new Monitor(this);stats.addView(chart,new LinearLayout.LayoutParams(-1,px(76)));
        traffic=label(stats,"",13,muted,false);
        report=label(stats,"",14,navy,true);
        probe=action(stats,"检测出口 IP",0xffdef3ee,teal,v->{Monitor.request=true;Monitor.quality="正在核对代理出口…";render();});
        LinearLayout box=card(pages[1],Color.WHITE);
        label(box,"我的节点",19,navy,true);
        help=label(box,"",14,muted,false);
        slots=action(box,"选择节点",navy,Color.WHITE,v->selectSlot());
        link=action(box,"导入节点链接",teal,Color.WHITE,v->importLink());
        choose=action(box,"选择加密文件",0xffdef3ee,teal,v->pick());
        remove=action(box,"移除当前节点",0xfff9ece8,0xff963e2a,v->new AlertDialog.Builder(this)
            .setTitle("从手机移除当前节点？").setMessage("此操作不会影响其他节点、电脑或服务器。")
            .setNegativeButton("取消",null).setPositiveButton("移除",(d,w)->{
                if(Tunnel.running||busy)return;
                try{Vault.clear(this);Tunnel.status="尚未连接";}catch(Exception e){toast("移除失败");}render();
            }).show());
        LinearLayout runningCard=card(pages[2],Color.WHITE);
        label(runningCard,"后台与通知",18,navy,true);
        background=label(runningCard,"",14,muted,false);
        permissions=action(runningCard,"通知设置",teal,Color.WHITE,v->notificationSetup(false));
        action(runningCard,"应用与电池设置",0xffe4f4ef,teal,v->{
            try{startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:"+getPackageName())));}
            catch(Exception ignored){toast("请在系统的应用设置中找到汐屿");}
        });
        LinearLayout tools=card(pages[2],Color.WHITE);
        label(tools,"诊断与记录",18,navy,true);
        action(tools,"一键诊断",teal,Color.WHITE,v->diagnose());
        action(tools,"连接日志",0xffe4f4ef,teal,v->new AlertDialog.Builder(this).setTitle("近期连接 · 仅本机")
            .setMessage(getSharedPreferences("history",0).getString("items","暂无记录"))
            .setPositiveButton("返回",null).setNeutralButton("清空", (d,i)->getSharedPreferences("history",0).edit().clear().apply()).show());
        label(pages[2],"使用说明  ·  1.4.0 Beta 2",14,navy,true);
        label(pages[2],"IPv4 隧道，局域网直连。连接、切网和每分钟通过 ipify 或 Amazon 核对出口，手动检测访问两家。开启分流后，匹配国内规则的域名由阿里公共 DNS 加密解析，其他公网域名通过节点使用 Cloudflare。断开或系统强制停止后可能恢复直连。",13,muted,false);
        setContentView(shell);
        startAfterPermission=saved!=null&&saved.getBoolean("continue");
        showPage(saved==null?0:saved.getInt("page",0));
    }
    private void toast(String s){Toast.makeText(this,s,Toast.LENGTH_LONG).show();}
    private void pick(){
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
        try{startActivityForResult(i,10);}catch(ActivityNotFoundException ex){toast("缺少系统文件选择器");}
    }
    private void requestConnect(){
        if(Tunnel.running){startService(new Intent(this,Tunnel.class).setAction(Tunnel.STOP));return;}
        if(!Vault.has(this)){showPage(1);return;}
        notificationSetup(true);
    }
    private void authorize(){
        try{
            Intent consent=VpnService.prepare(this);
            if(consent!=null)startActivityForResult(consent,11);
            else begin();
        }catch(Exception ex){toast("系统暂不允许使用 VPN，请检查设备策略");}
    }
    private void begin(){
        if(!Vault.has(this)||Tunnel.running)return;
        try{smart.setEnabled(false);startForegroundService(new Intent(this,Tunnel.class));}catch(Exception ex){toast("请允许汐屿在前台运行");}
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request==11){if(result==RESULT_OK)begin();else toast("没有获得 VPN 授权，未连接");return;}
        if(request!=10||result!=RESULT_OK||data==null||data.getData()==null||Tunnel.running)return;
        Uri uri=data.getData();
        EditText code=new EditText(this);code.setSingleLine(true);code.setHint("24 位导入码");code.setInputType(129);code.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(Vault.has(this)?"导入并替换当前节点？":"输入电脑上的导入码")
            .setMessage("仅导入自己导出的 .tide 文件。输入错误时会保留原节点。").setView(code).setNegativeButton("取消",null).setPositiveButton("确认导入",null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
        dialog.getButton(-1).setOnClickListener(v->{
            String key=code.getText().toString().trim();
            if(!key.replace(" ","").replace("-","").matches("[a-fA-F0-9]{24}")){code.setError("请输入完整的六组导入码");return;}
            if(busy||Tunnel.running)return;
            code.setText("");busy=true;render();dialog.setCancelable(false);dialog.getButton(-1).setEnabled(false);dialog.getButton(-2).setEnabled(false);
            new Thread(()->{
                boolean done=false;
                try(InputStream in=getContentResolver().openInputStream(uri)){
                    if(in==null)throw new IOException();
                    ByteArrayOutputStream buf=new ByteArrayOutputStream();byte[] chunk=new byte[2048];
                    for(int n;(n=in.read(chunk))!=-1;){if(buf.size()+n>16384)throw new IOException();buf.write(chunk,0,n);}
                    byte[] raw=Transfer.decrypt(buf.toByteArray(),key);
                    try{if(Tunnel.running)throw new IOException();Vault.save(this,raw);done=true;}finally{Arrays.fill(raw,(byte)0);}
                }catch(Exception ex){}
                final boolean ok=done;
                runOnUiThread(()->{
                    busy=false;if(isDestroyed()||isFinishing())return;
                    if(ok){dialog.dismiss();Tunnel.status="节点已导入";showPage(0);toast("导入成功。请删除传输文件，然后点击连接。");}
                    else{dialog.setCancelable(true);dialog.getButton(-1).setEnabled(true);dialog.getButton(-2).setEnabled(true);code.setError("请检查导入码和文件是否匹配");}
                    render();
                });
            },"import").start();
        });
    }
    private void render(){
        boolean saved=Vault.has(this),active=Tunnel.running,live=Tunnel.up;
        boolean allowed=Tunnel.allowed(this);
        int slot=Vault.slot(this)+1;
        route.setText("节点 "+slot+"     /     "+Monitor.link(this));
        state.setText(!saved?"添加节点":Tunnel.status);
        long seconds=(SystemClock.elapsedRealtime()-Tunnel.since)/1000;
        note.setText(live?String.format(Locale.ROOT,"%02d:%02d:%02d   ·   ",seconds/3600,seconds/60%60,seconds%60)+Tunnel.detail:
            active?"正在核对出口，可随时取消。":saved?"连接后可切到后台，通知栏可随时断开。":"已有链接或 .tide 文件？选择一种导入即可。");
        connect.setText(active?live?"断开连接":"取消连接":saved?"一键连接":"前往添加节点");
        connect.setEnabled(!busy);
        smart.setEnabled(!active&&!busy);routingLabel();
        reminder.setVisibility(!allowed&&saved?View.VISIBLE:View.GONE);
        stats.setVisibility(live?View.VISIBLE:View.GONE);
        down.setText(Monitor.download);up.setText(Monitor.upload);
        traffic.setText("收发速率合计    ·    本次流量 "+Monitor.total);
        chart.invalidate();
        report.setText(Monitor.quality.isEmpty()?"出口已验证  ·  可再次核对":Monitor.quality);
        probe.setEnabled(!Monitor.request&&!Monitor.quality.startsWith("正在")&&Monitor.network(this)!=null);
        help.setText(active?"请先在连接页断开，再切换或编辑节点。":saved?"切换到空位可以添加新节点，不会覆盖当前配置。":"直接粘贴汐屿分享链接，或在电脑上选择「连接安卓手机」，传送加密文件并输入导入码。");
        slots.setText("节点 "+slot+" / 5    ·    "+(active?"使用中":"选择位置"));slots.setEnabled(!active&&!busy);
        for(Button b:new Button[]{link,choose,remove}){b.setVisibility(active?View.GONE:View.VISIBLE);b.setEnabled(!busy);}
        link.setText(saved?"用链接替换":"导入节点链接");choose.setText(saved?"用文件替换":"导入 .tide 文件");
        if(!saved)remove.setVisibility(View.GONE);
        permissions.setText(allowed?"管理通知":"开启连接通知");
        background.setText((allowed?"已开启连接通知。":"尚未开启通知。")+"若锁屏后经常断开，请检查系统是否限制了汐屿的后台用电。");
    }
    private final Runnable update=new Runnable(){public void run(){render();handler.postDelayed(this,1000);}};
    @Override protected void onResume(){super.onResume();update.run();}
    @Override protected void onPause(){handler.removeCallbacks(update);super.onPause();}
}
