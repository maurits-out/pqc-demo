import java.security.Signature;

import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

void main() throws Exception {
    IO.println("========================================================================");
    IO.println("SLH-DSA (Stateless Hash-Based Digital Signature Algorithm) demonstration");
    IO.println("========================================================================");

    String message = "Learning post-quantum cryptography in Java :)";
    Security.addProvider(new BouncyCastleProvider());
    
    IO.println("\nSIGNER: Key pair generation");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("SLH-DSA", "BC");
    kpg.initialize(SLHDSAParameterSpec.slh_dsa_sha2_128s);
    KeyPair keyPair = kpg.generateKeyPair();
    PrivateKey privateKey = keyPair.getPrivate();
    PublicKey publicKey = keyPair.getPublic();
    IO.println("* Created keypair with algorithm " + publicKey.getAlgorithm());

    IO.println("\nSIGNER: Message signing");
    IO.println("* Message to sign: " + message);
    Signature signer = Signature.getInstance("SLH-DSA", "BC");
    signer.initSign(privateKey);
    signer.update(message.getBytes());
    byte[] signature = signer.sign();
    IO.println("* Signature length (in bytes): " + signature.length);
    IO.println("* Generated signature: " + encode(signature).substring(0, 50) + "(...)");

    IO.println("\nRECIPIENT: Signature verification");
    IO.println("* Got public key from signer: " + encode(publicKey.getEncoded()).substring(0, 50) + "...");
    Signature verifier = Signature.getInstance("SLH-DSA", "BC");
    verifier.initVerify(publicKey);
    verifier.update(message.getBytes());
    boolean result = verifier.verify(signature);
    IO.println("* Signature verification successful: " + result);

    String tamperedMessage = message + " (tampered)";
    Signature tamperedVerifier = Signature.getInstance("SLH-DSA", "BC");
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
