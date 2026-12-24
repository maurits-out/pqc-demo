# Post-quantum cryptography demos

This project contains small Java examples for learning how post-quantum key establishment and digital signatures work. They use the Java cryptography APIs and Bouncy Castle; the examples are intended for learning, not as a complete production protocol.

## Demos

### ML-KEM

`MLKEMDemo` demonstrates a sender and recipient establishing the same secret with ML-KEM-768. The recipient generates a key pair, the sender encapsulates to the public key, and the recipient decapsulates the resulting ciphertext. The demo prints SHA-256 fingerprints of both shared secrets and checks that they match.

Both sides derive an AES key from the shared secret with HKDF-SHA-256. The sender encrypts a sample message with AES-GCM, and the recipient decrypts it.

### ML-DSA

`MLDSADemo` generates an ML-DSA-65 key pair, signs a sample message, and verifies the signature. It then verifies the same signature against a modified message to show that verification fails when the signed content changes.

### SLH-DSA

`SLHDSADemo` demonstrates the same signing and verification steps with SLH-DSA, using the SHA2-128s parameter set from Bouncy Castle. It also checks the signature against a modified message.

## Requirements

- JDK 25 or later. The source files use Java compact source-file syntax and the `IO.println` API.
- Maven.
- The Bouncy Castle provider dependency declared in `pom.xml` (Maven downloads it when needed).

ML-KEM and ML-DSA use the JDK's cryptography provider. SLH-DSA explicitly uses Bouncy Castle.

## Build and run

Compile the project:

```sh
mvn compile
```

Build a runtime classpath containing the compiled examples and the Maven dependencies:

```sh
mvn dependency:build-classpath -Dmdep.outputFile=target/dependency-classpath.txt
```

Run an example by placing `target/classes` and the generated dependency classpath on Java's classpath. On macOS or Linux:

```sh
java -cp "target/classes:$(cat target/dependency-classpath.txt)" MLKEMDemo
java -cp "target/classes:$(cat target/dependency-classpath.txt)" MLDSADemo
java -cp "target/classes:$(cat target/dependency-classpath.txt)" SLHDSADemo
```

On Windows, use `;` instead of `:` between classpath entries. The demos are in the unnamed package, so use the class names shown above.

## Important notes

- ML-KEM establishes a shared secret; it does not authenticate the sender. A real protocol needs a separate authentication mechanism.
- AES-GCM requires a unique nonce for every encryption under the same key. The demo creates a random nonce for its single message and reuses it only to decrypt that message.
- The printed secret and key fingerprints are hashes for comparison. Do not print or log raw secret keys in real applications.
- The examples use in-memory values to keep the flows visible. They do not implement message transport, identity management, or persistent key storage.
