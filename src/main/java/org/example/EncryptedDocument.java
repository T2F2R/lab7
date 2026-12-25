package org.example;

public record EncryptedDocument(byte[] nonce, byte[] ciphertext) {
}
