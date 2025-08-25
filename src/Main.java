import ayanami.RSACryptoOAEP.RSACryptoOAEP;

import java.util.Base64;


public class Main {
    public static void main(String[] args) throws Exception {
        RSACryptoOAEP a=new RSACryptoOAEP();

        a.ReadKey("./public.der","./private.der");
        String s="Hello World";

        byte[] encrypted=a.encrypt(s);
        System.out.println("密文（Base64）: " + Base64.getEncoder().encodeToString(encrypted));
        a.SaveEncrypted(encrypted,"./密文.bin");

        String decrypted=a.decrypt(encrypted);
        System.out.println("解密后: " + decrypted);
    }
}



