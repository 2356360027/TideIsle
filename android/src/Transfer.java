package app.tideisle.android;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import javax.crypto.*;
import javax.crypto.spec.*;

final class Transfer {
    static byte[] decrypt(byte[] data,String input) throws Exception {
        String code=input.toUpperCase(Locale.ROOT).replace(" ","").replace("-","");
        byte[] magic="TIDE1".getBytes(StandardCharsets.US_ASCII);
        if(!code.matches("[A-F0-9]{24}")||data.length<50||data.length>16384||
            !Arrays.equals(magic,Arrays.copyOf(data,5)))throw new IllegalArgumentException();
        PBEKeySpec spec=new PBEKeySpec(code.toCharArray(),Arrays.copyOfRange(data,5,21),210000,256);
        byte[] key=SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        try {
            Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,data,21,12));
            c.updateAAD(magic);
            return c.doFinal(data,33,data.length-33);
        }finally{Arrays.fill(key,(byte)0);spec.clearPassword();}
    }
}
