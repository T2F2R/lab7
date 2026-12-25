package org.example;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;

public class PerformanceExperiment {

    @FunctionalInterface
    interface Operation {
        Object run() throws Exception;
    }

    private static volatile Object sink;

    static double measure(Operation op) throws Exception {
        for (int i = 0; i < 5; i++) sink = op.run();
        long start = System.nanoTime();
        for (int i = 0; i < 20; i++) sink = op.run();
        return (System.nanoTime() - start) / 20.0 / 1_000_000;
    }

    static double medianOfThree(Operation op) throws Exception {
        double[] values = new double[3];
        for (int i = 0; i < 3; i++) values[i] = measure(op);
        Arrays.sort(values);
        return values[1];
    }

    public void run() throws Exception {
        HashService hash = new HashServiceImpl();
        EncryptionService encryption = new EncryptionServiceImpl();
        SignatureService signature = new SignatureServiceImpl();
        MacService mac = new MacServiceImpl();

        KeyGenerator aesGen = KeyGenerator.getInstance("AES");
        aesGen.init(256);
        SecretKey aesKey = aesGen.generateKey();

        KeyGenerator hmacGen = KeyGenerator.getInstance("HmacSHA256");
        hmacGen.init(256);
        SecretKey macKey = hmacGen.generateKey();

        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(3072);
        KeyPair pair = rsa.generateKeyPair();
        PrivateKey privateKey = pair.getPrivate();
        PublicKey publicKey = pair.getPublic();

        int[] sizes = {1024, 1_048_576, 10_485_760};
        String[] labels = {"1 Кб", "1 Мб", "10 Мб"};

        System.out.println("=== Эксперимент 5: время выполнения (мс) ===");
        System.out.printf("%-25s %12s %12s %12s%n", "Операция", labels[0], labels[1], labels[2]);

        for (int s = 0; s < sizes.length; s++) {
            int size = sizes[s];
            byte[] data = new byte[size];
            for (int i = 0; i < size; i++) data[i] = (byte) (i % 251);

            EncryptedDocument encDoc = encryption.encrypt(data, aesKey);
            byte[] sig = signature.sign(data, privateKey);

            double tHash = medianOfThree(() -> hash.hash(data));
            double tEnc = medianOfThree(() -> encryption.encrypt(data, aesKey));
            double tDec = medianOfThree(() -> encryption.decrypt(encDoc, aesKey));
            double tMac = medianOfThree(() -> mac.compute(data, macKey));
            double tSign = medianOfThree(() -> signature.sign(data, privateKey));
            double tVerify = medianOfThree(() -> signature.verify(data, sig, publicKey));

            if (s == 0) {
                System.out.printf("%-25s", "SHA-256");
                System.out.printf(" %12.6f", tHash);
            } else {
                System.out.printf("%-25s %12.6f%n", "", tHash);
            }
            System.out.printf("%-25s %12.6f%n", "AES-GCM шифрование", tEnc);
            System.out.printf("%-25s %12.6f%n", "AES-GCM расшифрование", tDec);
            System.out.printf("%-25s %12.6f%n", "HMAC-SHA256", tMac);
            System.out.printf("%-25s %12.6f%n", "RSA подпись", tSign);
            System.out.printf("%-25s %12.6f%n", "RSA проверка", tVerify);
            System.out.println();
        }
    }
}