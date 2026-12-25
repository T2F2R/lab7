package org.example;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;

public interface SignatureService {
    byte[] sign(byte[] data, PrivateKey key) throws GeneralSecurityException;
    boolean verify(byte[] data, byte[] signature, PublicKey key) throws GeneralSecurityException;
}