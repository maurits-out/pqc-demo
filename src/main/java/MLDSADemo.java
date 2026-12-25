import java.security.Signature;

void main() throws Exception {
    IO.println("=======================================================================");
    IO.println("ML-DSA (Module-Lattice-Based Digital Signature Algorithm) demonstration");
    IO.println("=======================================================================");

    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    String message = "Learning post-quantum cryptography in Java :)";
    
    IO.println("\nSIGNER: Key pair generation");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
    kpg.initialize(NamedParameterSpec.ML_DSA_65);
    KeyPair keyPair = kpg.generateKeyPair();
    PrivateKey privateKey = keyPair.getPrivate();
    PublicKey publicKey = keyPair.getPublic();
    IO.println("* Created keypair with algorithm " + publicKey.getAlgorithm());

    IO.println("\nSIGNER: Message signing");
    IO.println("* Message to sign: " + message);
    IO.println("* Signing message with private key having fingerprint: " + encodedFingerprint(privateKey, digest));
    Signature signer = Signature.getInstance("ML-DSA");
    signer.initSign(privateKey);
    signer.update(message.getBytes());
    byte[] signature = signer.sign();
    IO.println("* Signature length (in bytes): " + signature.length);
    IO.println("* Generated signature: " + encode(signature).substring(0, 50) + "(...)");

    IO.println("\nRECIPIENT: Signature verification");
    IO.println("* Got public key from signer having fingerprint: " + encodedFingerprint(publicKey, digest));
    Signature verifier = Signature.getInstance("ML-DSA");
    verifier.initVerify(publicKey);
    verifier.update(message.getBytes());
    boolean result = verifier.verify(signature);
    IO.println("* Signature verification successful: " + result);

    String tamperedMessage = message + " (tampered)";
    Signature tamperedVerifier = Signature.getInstance("ML-DSA");
    tamperedVerifier.initVerify(publicKey);
    tamperedVerifier.update(tamperedMessage.getBytes());
    boolean tamperedResult = tamperedVerifier.verify(signature);
    IO.println("\nRECIPIENT: Verification after message modification");
    IO.println("* Modified message: " + tamperedMessage);
    IO.println("* Signature verification successful: " + tamperedResult);
}

String encode(byte[] payload) {
    return Base64.getEncoder().encodeToString(payload);
}

String encodedFingerprint(AsymmetricKey key, MessageDigest digest) {
    byte[] fingerprint = digest.digest(key.getEncoded());
    return encode(fingerprint);
}
