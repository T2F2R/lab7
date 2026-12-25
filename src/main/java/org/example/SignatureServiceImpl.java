package org.example;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

public class SignatureServiceImpl implements SignatureService {

    private static final String ALGORITHM = "SHA256withRSA";

    @Override
    public byte[] sign(byte[] data, PrivateKey key) throws GeneralSecurityException {
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(key);
        signer.update(data);
        return signer.sign();
    }

    @Override
    public boolean verify(byte[] data, byte[] signature, PublicKey key) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(key);
        verifier.update(data);
        return verifier.verify(signature);
    }

    public String providerName() throws GeneralSecurityException {
        return Signature.getInstance(ALGORITHM).getProvider().getName();
    }
}