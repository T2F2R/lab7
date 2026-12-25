package org.example;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;

public class MacServiceImpl implements MacService {

    private static final String ALGORITHM = "HmacSHA256";

    @Override
    public byte[] compute(byte[] data, SecretKey key) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(ALGORITHM);
        mac.init(key);
        return mac.doFinal(data);
    }

    @Override
    public boolean verify(byte[] data, byte[] tag, SecretKey key) throws GeneralSecurityException {
        byte[] computed = compute(data, key);
        return MessageDigest.isEqual(computed, tag);
    }

    public String providerName() throws GeneralSecurityException {
        return Mac.getInstance(ALGORITHM).getProvider().getName();
    }
}