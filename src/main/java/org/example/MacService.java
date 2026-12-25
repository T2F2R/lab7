package org.example;

import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;

public interface MacService {
    byte[] compute(byte[] data, SecretKey key) throws GeneralSecurityException;
    boolean verify(byte[] data, byte[] tag, SecretKey key) throws GeneralSecurityException;
}