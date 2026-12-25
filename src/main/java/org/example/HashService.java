package org.example;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

public interface HashService {
    byte[] hash(byte[] data) throws GeneralSecurityException;
    byte[] hash(Path file) throws IOException, GeneralSecurityException;
}