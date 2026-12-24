void main() throws Exception {
    IO.println("=======================================================================");
    IO.println("ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) demonstration");
    IO.println("=======================================================================");

    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    SecureRandom secureRandom = new SecureRandom();
    String message = "Learning post-quantum cryptography in Java :)";
    byte[] context = "PQCDemo".getBytes();

    IO.println("\nRECIPIENT: Key pair generation");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM");
    kpg.initialize(NamedParameterSpec.ML_KEM_768);
    KeyPair keyPair = kpg.generateKeyPair();
    PublicKey publicKey = keyPair.getPublic();
    IO.println("* Created keypair with algorithm " + keyPair.getPublic().getAlgorithm());

    IO.println("\nSENDER: Encapsulation");
    IO.println("* Got public key from recipient: (SHA256) " + encode(digest.digest(publicKey.getEncoded())));
    KEM senderKEM = KEM.getInstance("ML-KEM");
    KEM.Encapsulator encapsulator = senderKEM.newEncapsulator(publicKey);
    KEM.Encapsulated encapsulated = encapsulator.encapsulate();
    SecretKey senderSharedSecretKey = encapsulated.key();
    byte[] senderSecretFingerprint = digest.digest(senderSharedSecretKey.getEncoded());
    byte[] ciphertext = encapsulated.encapsulation();
    IO.println("* Sender shared-secret fingerprint (SHA256) " + encode(senderSecretFingerprint));
    IO.println("* Cipher text length (in bytes): " + ciphertext.length);

    IO.println("\nRECIPIENT: Decapsulation");
    KEM recipientKEM = KEM.getInstance("ML-KEM");
    KEM.Decapsulator decapsulator = recipientKEM.newDecapsulator(keyPair.getPrivate());
    SecretKey recipientSharedSecretKey = decapsulator.decapsulate(ciphertext);
    byte[] recipientSecretFingerprint = digest.digest(recipientSharedSecretKey.getEncoded());
    IO.println("* Recipient shared-secret fingerprint (SHA256): " + encode(recipientSecretFingerprint));
    boolean sharedSecretsMatch = java.util.Arrays.equals(senderSecretFingerprint, recipientSecretFingerprint);
    IO.println("* Shared-secret fingerprints match: " + sharedSecretsMatch);
    if (!sharedSecretsMatch) {
        throw new IllegalStateException("ML-KEM sender and recipient derived different shared secrets");
    }

    IO.println("\nSENDER: Generating encryption key");
    KDF senderKdf = KDF.getInstance("HKDF-SHA256");
    SecretKey encryptionKey = senderKdf.deriveKey("AES", HKDFParameterSpec.ofExtract()
        .addIKM(senderSharedSecretKey)
        .thenExpand(context, 32));
    IO.println("* Generated encryption key: (SHA256) " + encode(digest.digest(encryptionKey.getEncoded())));

    IO.println("\nSENDER: Encryption");
    byte[] iv = new byte[12];
    secureRandom.nextBytes(iv);      
    Cipher senderCipher = Cipher.getInstance("AES/GCM/NoPadding");
    senderCipher.init(Cipher.ENCRYPT_MODE, encryptionKey, new GCMParameterSpec(128, iv));
    byte[] encryptedPayload = senderCipher.doFinal(message.getBytes());
    IO.println("* Message to encrypt: " + message);
    IO.println("* Encrypted message: " + encode(encryptedPayload));

    IO.println("\nRECIPIENT: Generating decryption key");
    KDF recipientKdf = KDF.getInstance("HKDF-SHA256");
    SecretKey decryptionKey = recipientKdf.deriveKey("AES", HKDFParameterSpec.ofExtract()
        .addIKM(recipientSharedSecretKey)
        .thenExpand(context, 32));
    IO.println("* Generated decryption key: (SHA256) " + encode(digest.digest(decryptionKey.getEncoded())));

    IO.println("\nRECIPIENT: Decryption");
    Cipher recipientCipher = Cipher.getInstance("AES/GCM/NoPadding");
    recipientCipher.init(Cipher.DECRYPT_MODE, decryptionKey, new GCMParameterSpec(128, iv));
    byte[] decrypted = recipientCipher.doFinal(encryptedPayload);
    String recoveredMessage = new String(decrypted);
    IO.println("* Recovered message: " + recoveredMessage);
}

String encode(byte[] payload) {
    return Base64.getEncoder().encodeToString(payload);
}
