package com.example.pam.sshjumpserver;

import java.io.FileInputStream;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Enumeration;
import javax.crypto.Cipher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public final class EncryptAndDecryptUtility {

	public static PublicKey publicKey = null;
	public static PrivateKey privateKey = null;
    private static final Logger LOGGER = LoggerFactory.getLogger(EncryptAndDecryptUtility.class);
    private static final String RSA_ALGORITHM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String KEYSTORE_TYPE = "PKCS12";

    private EncryptAndDecryptUtility() {
		// Private constructor to prevent instantiation
	}
    
    public static void setPublicKey(PublicKey publicKey) {
		EncryptAndDecryptUtility.publicKey = publicKey;
	}

	public static void setPrivateKey(PrivateKey privateKey) {
		EncryptAndDecryptUtility.privateKey = privateKey;
	}

    public static String encrypt(PublicKey publicKey, String message) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);
        byte[] encryptedBytes = cipher.doFinal(message.getBytes());
        return Base64.getEncoder().encodeToString(encryptedBytes);
    }

    public static String decrypt(PrivateKey privateKey, String encryptedMessage) throws GeneralSecurityException {
        byte[] encryptedBytes = Base64.getDecoder().decode(encryptedMessage);
        Cipher cipher = Cipher.getInstance(RSA_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return new String(cipher.doFinal(encryptedBytes));
    }

    public static PublicKey getPublicKey(String pfxPath, String base64Password) {
        try (FileInputStream fis = new FileInputStream(pfxPath)) {
            char[] password = decodePassword(base64Password);
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
            keyStore.load(fis, password);

            String alias = getFirstAlias(keyStore);
            X509Certificate cert = (X509Certificate) keyStore.getCertificate(alias);
            return cert != null ? cert.getPublicKey() : null;
        } catch (Exception e) {
            LOGGER.error("Error while loading public key", e);
            return null;
        }
    }

    public static PrivateKey getPrivateKey(String pfxPath, String base64Password) {
        try (FileInputStream fis = new FileInputStream(pfxPath)) {
            char[] password = decodePassword(base64Password);
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
            keyStore.load(fis, password);

            String alias = getFirstAlias(keyStore);
            Key key = keyStore.getKey(alias, password);

            if (key instanceof PrivateKey privatekey) {
                return privatekey;
            } else {
                LOGGER.warn("Key retrieved is not a PrivateKey");
            }
        } catch (Exception e) {
            LOGGER.error("Error while loading private key", e);
        }

        return null;
    }

    private static char[] decodePassword(String base64Password) {
        byte[] decodedBytes = Base64.getDecoder().decode(base64Password);
        return new String(decodedBytes).toCharArray();
    }

    private static String getFirstAlias(KeyStore keyStore) throws KeyStoreException {
        Enumeration<String> aliases = keyStore.aliases();
        if (aliases.hasMoreElements()) {
            return aliases.nextElement();
        } else {
            throw new KeyStoreException("No aliases found in the keystore");
        }
    }
}
