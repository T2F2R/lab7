package org.example;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.AEADBadTagException;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;

public class Main {

    public static void main(String[] args) throws Exception {
        Path dir = Path.of("work");
        Path source = dir.resolve("document.txt");

        if (!Files.exists(source)) {
            System.err.println("Не найден файл: " + source);
            System.exit(1);
        }

        ProviderInfoService providerInfo = new ProviderInfoService();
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

        byte[] data = Files.readAllBytes(source);

        byte[] digest = hash.hash(source);
        Files.writeString(dir.resolve("document.sha256"),
                HexFormat.of().formatHex(digest));

        byte[] sig = signature.sign(data, privateKey);
        Files.write(dir.resolve("document.sig"), sig);

        byte[] tag = mac.compute(data, macKey);
        Files.write(dir.resolve("document.mac"), tag);

        EncryptedDocument enc = encryption.encrypt(data, aesKey);
        try (OutputStream out = Files.newOutputStream(dir.resolve("document.enc"))) {
            out.write(enc.nonce());
            out.write(enc.ciphertext());
        }

        System.out.println("Отправитель");
        System.out.println("document.txt размер: " + data.length + " байт");
        System.out.println("document.sha256: " + HexFormat.of().formatHex(digest));
        System.out.println("document.sig размер: " + sig.length + " байт");
        System.out.println("document.mac размер: " + tag.length + " байт");
        System.out.println("document.enc размер: " + (enc.nonce().length + enc.ciphertext().length) + " байт");

        System.out.println("\nПровайдеры");
        System.out.println("MessageDigest: " + ((HashServiceImpl) hash).providerName());
        System.out.println("Cipher:        " + ((EncryptionServiceImpl) encryption).providerName(aesKey, enc));
        System.out.println("Signature:     " + ((SignatureServiceImpl) signature).providerName());
        System.out.println("Mac:           " + ((MacServiceImpl) mac).providerName());

        byte[] raw = Files.readAllBytes(dir.resolve("document.enc"));
        if (raw.length < 28) throw new IOException("Файл слишком короткий");

        EncryptedDocument received = new EncryptedDocument(
                Arrays.copyOfRange(raw, 0, 12),
                Arrays.copyOfRange(raw, 12, raw.length));

        byte[] restored;
        try {
            restored = encryption.decrypt(received, aesKey);
        } catch (AEADBadTagException e) {
            System.err.println("Аутентификация GCM не пройдена: документ отклонён");
            return;
        }

        byte[] expectedHash = HexFormat.of().parseHex(
                Files.readString(dir.resolve("document.sha256")));
        byte[] expectedSig = Files.readAllBytes(dir.resolve("document.sig"));
        byte[] expectedTag = Files.readAllBytes(dir.resolve("document.mac"));

        boolean hashOk = java.security.MessageDigest.isEqual(hash.hash(restored), expectedHash);
        boolean sigOk = signature.verify(restored, expectedSig, publicKey);
        boolean macOk = mac.verify(restored, expectedTag, macKey);

        System.out.println("\nПолучатель");
        System.out.println("Хеш совпадает:     " + hashOk);
        System.out.println("Подпись верна:     " + sigOk);
        System.out.println("HMAC верен:        " + macOk);

        if (hashOk && sigOk && macOk) {
            Path restoredPath = dir.resolve("restored.txt");
            Files.write(restoredPath, restored);
            long mismatch = Files.mismatch(source, restoredPath);
            System.out.println("Files.mismatch():  " + mismatch);
            System.out.println("Документ восстановлен: " + restoredPath);
        } else {
            System.out.println("Проверки не пройдены — restored.txt не создаётся.");
        }

        runExperiments(dir, source, data, hash, encryption, signature, mac,
                aesKey, macKey, privateKey, publicKey);

        new PerformanceExperiment().run();
    }

    private static void runExperiments(Path dir, Path source, byte[] data,
                                       HashService hash, EncryptionService encryption,
                                       SignatureService signature, MacService mac,
                                       SecretKey aesKey, SecretKey macKey,
                                       PrivateKey privateKey, PublicKey publicKey) throws Exception {


        System.out.println("\nЭксперимент 1: изменение одного символа");
        String text = Files.readString(source, StandardCharsets.UTF_8);
        String modified = text.replaceFirst("a", "b");
        if (modified.equals(text) && !text.isEmpty()) {
            modified = "Z" + text.substring(1);
        }
        Path modifiedPath = dir.resolve("document_modified.txt");
        Files.writeString(modifiedPath, modified, StandardCharsets.UTF_8);

        byte[] origHash = hash.hash(source);
        byte[] modHash = hash.hash(modifiedPath);

        byte[] tag = mac.compute(data, macKey);
        byte[] modifiedBytes = Files.readAllBytes(modifiedPath);
        boolean hmacOnModified = mac.verify(modifiedBytes, tag, macKey);

        System.out.printf("Исходный SHA-256 (12): %s, длина: %d байт%n",
                HexFormat.of().formatHex(origHash).substring(0, 12), origHash.length);
        System.out.printf("Изменённый SHA-256(12): %s, длина: %d байт%n",
                HexFormat.of().formatHex(modHash).substring(0, 12), modHash.length);
        System.out.println("HMAC для изменённого с исходным тегом: " + hmacOnModified);
        System.out.println("Длина хеша сохранилась, потому что SHA-256 всегда выдаёт 32 байта независимо от входа.");
        System.out.println("По файлу и эталонному хешу можно проверить только целостность (совпадает ли хеш).");

        System.out.println("\n--- Эксперимент 2: повторное шифрование ---");
        EncryptedDocument enc1 = encryption.encrypt(data, aesKey);
        EncryptedDocument enc2 = encryption.encrypt(data, aesKey);

        boolean nonceEq = Arrays.equals(enc1.nonce(), enc2.nonce());
        boolean ctEq = Arrays.equals(enc1.ciphertext(), enc2.ciphertext());

        byte[] dec1 = encryption.decrypt(enc1, aesKey);
        byte[] dec2 = encryption.decrypt(enc2, aesKey);
        boolean decEq = Arrays.equals(dec1, dec2) && Arrays.equals(dec1, data);

        System.out.println("Nonce совпали:           " + nonceEq);
        System.out.println("Шифротексты совпали:     " + ctEq);
        System.out.println("Восстановленные совпали: " + decEq);
        System.out.println("Nonce случайный, поэтому шифротексты разные, но оба восстанавливают исходные данные.");

        System.out.println("\nЭксперимент 3: повреждённый файл");
        byte[] copy = Files.readAllBytes(dir.resolve("document.enc"));
        copy[12] ^= 1;
        Path damagedPath = dir.resolve("damaged.enc");
        Files.write(damagedPath, copy);

        EncryptedDocument damaged = new EncryptedDocument(
                Arrays.copyOfRange(copy, 0, 12),
                Arrays.copyOfRange(copy, 12, copy.length));

        boolean outputExists = Files.exists(dir.resolve("damaged_restored.txt"));
        try {
            byte[] result = encryption.decrypt(damaged, aesKey);
            System.out.println("Расшифрование повреждённого файла: успешно (неожиданно)");
            Files.write(dir.resolve("damaged_restored.txt"), result);
            outputExists = true;
        } catch (AEADBadTagException e) {
            System.out.println("Расшифрование повреждённого файла: отказ (AEADBadTagException)");
            System.out.println("Выходной файл создан: " + outputExists);
        }
        System.out.println("Одно исключение не говорит о причине: тег не проходит и при изменении шифротекста, и при неверном ключе, и при повреждении nonce/тега.");

        System.out.println("\nЭксперимент 4: проверка подписи");
        byte[] sig = signature.sign(data, privateKey);

        KeyPairGenerator rsa2 = KeyPairGenerator.getInstance("RSA");
        rsa2.initialize(3072);
        KeyPair pair2 = rsa2.generateKeyPair();

        boolean v1 = signature.verify(data, sig, publicKey);
        boolean v2 = signature.verify(modifiedBytes, sig, publicKey);
        boolean v3 = signature.verify(data, sig, pair2.getPublic());

        System.out.println("Исходный + первая пара:   " + v1 + " (ожидается true)");
        System.out.println("Изменённый + первая пара: " + v2 + " (ожидается false)");
        System.out.println("Исходный + вторая пара:   " + v3 + " (ожидается false)");
        System.out.println("Причины разные: во втором случае изменены данные, в третьем — ключ не тот.");
        System.out.println("Получатель узнаёт ключ отправителя из доверенного канала (сертификат, заранее известный открытый ключ).");
    }
}