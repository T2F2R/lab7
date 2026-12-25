package org.example;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

public class EncryptionServiceImpl implements EncryptionService {

    private static final int NONCE_LENGTH = 12;
    private static final int TAG_BITS = 128;

    @Override
    public EncryptedDocument encrypt(byte[] data, SecretKey key) throws GeneralSecurityException {
        byte[] nonce = new byte[NONCE_LENGTH];
        new SecureRandom().nextBytes(nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
        byte[] ciphertext = cipher.doFinal(data);

        return new EncryptedDocument(nonce, ciphertext);
    }

    @Override
    public byte[] decrypt(EncryptedDocument doc, SecretKey key) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, doc.nonce()));
        return cipher.doFinal(doc.ciphertext());
    }

    public String providerName(SecretKey key, EncryptedDocument doc) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, doc.nonce()));
        return cipher.getProvider().getName();
    }
}