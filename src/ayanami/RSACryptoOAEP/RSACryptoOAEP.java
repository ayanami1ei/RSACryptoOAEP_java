package ayanami.RSACryptoOAEP;

//import javax.crypto.spec.MGF1ParameterSpec;
import java.security.*;
import java.io.*;
import java.nio.file.*;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.OAEPParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.spec.PSource;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;


public class RSACryptoOAEP {
    private PublicKey publicKey;
    private PrivateKey privateKey;
    private OAEPParameterSpec oaepParams;

    public RSACryptoOAEP() throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, InvalidKeyException {
        this. oaepParams = new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT
        );

    }

    private static PublicKey loadPublicKey(String filename) throws Exception {
        byte[] keyBytes = Files.readAllBytes(Paths.get(filename));
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePublic(spec);
    }

    private static PrivateKey loadPrivateKey(String filename) throws Exception {
        byte[] keyBytes = Files.readAllBytes(Paths.get(filename));
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePrivate(spec);
    }

    public void ReadKey(String PubKeyPath,String PrivKeyPath) throws Exception {
        try
        {
            // 1. 读取密钥
             publicKey = loadPublicKey(PubKeyPath);
             privateKey = loadPrivateKey(PrivKeyPath);
        }
        catch (Exception e) {
            // 1. 生成 RSA 密钥对
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(8192);
            KeyPair keyPair = keyGen.generateKeyPair();

            // 2. 获取编码后的 key
            byte[] publicKeyBytes = keyPair.getPublic().getEncoded();   // X.509
            byte[] privateKeyBytes = keyPair.getPrivate().getEncoded(); // PKCS#8

            // 3. 写入 DER 文件（不带任何头）
            try (FileOutputStream pubOut = new FileOutputStream(PubKeyPath)) {
                pubOut.write(publicKeyBytes);
            }

            try (FileOutputStream privOut = new FileOutputStream(PrivKeyPath)) {
                privOut.write(privateKeyBytes);
            }

            System.out.println("密钥成功写入 "+PubKeyPath+" 和 "+PrivKeyPath);

            publicKey = loadPublicKey(PubKeyPath);
            privateKey = loadPrivateKey(PrivKeyPath);
        }


    }

    public byte[] encrypt(String plaintext) throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException {
        // 2. 加密数据（使用 OAEP 填充）
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepParams);
        byte[] encrypted = cipher.doFinal(plaintext.getBytes());

        return encrypted;
    }

    public String decrypt(byte[] encrypted) throws NoSuchPaddingException, NoSuchAlgorithmException, IllegalBlockSizeException, BadPaddingException, InvalidAlgorithmParameterException, InvalidKeyException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey, oaepParams);
        String decrypted = new String(cipher.doFinal(encrypted));

        return decrypted;
    }

    public void SaveEncrypted(byte[] data, String filename) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(filename)) {
            fos.write(data);
        }
    }
}