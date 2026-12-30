package app.tideisle.android;

import android.content.*;
import android.security.keystore.*;
import android.util.Base64;
import java.security.KeyStore;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.nio.charset.StandardCharsets;
import org.json.*;

final class Vault {
    private static final String ID="TideIsleNode";
    static int slot(Context c){return c.getSharedPreferences("options",0).getInt("slot",0);}
    static void select(Context c,int id){
        if(Tunnel.running||id<0||id>=5)return;
        c.getSharedPreferences("options",0).edit().putInt("slot",id).apply();
    }
    static SharedPreferences at(Context c,int id){return c.getSharedPreferences(id==0?"node":"node"+id,0);}
    private static SharedPreferences prefs(Context c){return at(c,slot(c));}
    private static String alias(Context c){return slot(c)==0?ID:ID+slot(c);}
    static boolean has(Context c){return prefs(c).contains("sealed");}
    private static SecretKey key(Context c,boolean create)throws Exception{
        String ID=alias(c);
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        if(ks.containsAlias(ID))return (SecretKey)ks.getKey(ID,null);
        if(!create)throw new IllegalStateException();
        KeyGenerator gen=KeyGenerator.getInstance("AES","AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(ID,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes("GCM").setEncryptionPaddings("NoPadding").build());
        return gen.generateKey();
    }
    static void clear(Context c)throws Exception{
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        ks.deleteEntry(alias(c));
        if(!prefs(c).edit().clear().commit())throw new IllegalStateException();
    }
    static void save(Context c,byte[] plain)throws Exception{
        Outbound.read(plain);
        Cipher aes=Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE,key(c,true));
        byte[] sealed=aes.doFinal(plain),iv=aes.getIV();
        if(iv.length!=12)throw new IllegalStateException();
        byte[] data=ByteBuffer.allocate(12+sealed.length).put(iv).put(sealed).array();
        if(!prefs(c).edit().putString("sealed",Base64.encodeToString(data,Base64.NO_WRAP)).commit())throw new IllegalStateException();
    }
    static JSONObject load(Context c)throws Exception{
        byte[] data=Base64.decode(prefs(c).getString("sealed",""),Base64.DEFAULT);
        Cipher aes=Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.DECRYPT_MODE,key(c,false),new GCMParameterSpec(128,data,0,12));
        byte[] raw=aes.doFinal(data,12,data.length-12);
        try{return Outbound.read(raw);}finally{Arrays.fill(raw,(byte)0);}
    }
}
