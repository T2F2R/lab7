package org.example;

import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;

public interface EncryptionService {
    EncryptedDocument encrypt(byte[] data, SecretKey key) throws GeneralSecurityException;
    byte[] decrypt(EncryptedDocument doc, SecretKey key) throws GeneralSecurityException;
}