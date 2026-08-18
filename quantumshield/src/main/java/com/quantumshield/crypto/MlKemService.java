package com.quantumshield.crypto;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import javax.crypto.KeyGenerator;

import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.springframework.stereotype.Service;

import com.quantumshield.exception.CryptoException;

/**
 * ML-KEM-768 (FIPS 203) via the Bouncy Castle "BC" provider — see teaching
 * notes in conversation history for why this is a fundamentally different
 * operation from RSA encryption (a KEM generates a shared secret and its
 * encapsulation together, rather than encrypting caller-supplied data).
 *
 * We request a 256-bit shared secret so it drops directly into AesService
 * as an AES-256 key with no conversion step — this is what
 * MlKemHybridService does.
 */
@Service
public class MlKemService {

    private static final String ALGORITHM = "ML-KEM";
    private static final String PROVIDER = "BC";
    private static final int SHARED_SECRET_BITS = 256;

    private final SecureRandom secureRandom = new SecureRandom();

    public record KeyPairResult(String publicKeyBase64, String privateKeyBase64) {}
    public record EncapsulationResult(String sharedSecretBase64, String encapsulationBase64) {}

    public KeyPairResult generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM, PROVIDER);
            // ML-KEM-768 targets a security level roughly comparable to
            // AES-192 and is NIST's recommended default parameter set —
            // ML-KEM-512 trades security for speed/size, ML-KEM-1024 is the
            // more conservative (larger, slower) high-security option.
            generator.initialize(MLKEMParameterSpec.ml_kem_768, secureRandom);
            KeyPair keyPair = generator.generateKeyPair();

            return new KeyPairResult(
                    Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()),
                    Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded())
            );
        } catch (Exception e) {
            throw new CryptoException("ML-KEM key pair generation failed: " + e.getMessage(), e);
        }
    }

    // Sender side: generates a fresh random shared secret AND the
    // encapsulation the recipient needs to recover it — one atomic
    // operation, using ONLY the recipient's public key.
    public EncapsulationResult encapsulate(String publicKeyBase64) {

        PublicKey publicKey = decodePublicKey(publicKeyBase64);

        try {
            KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITHM, PROVIDER);
            keyGen.init(new KEMGenerateSpec(publicKey, "AES", SHARED_SECRET_BITS), secureRandom);

            SecretKeyWithEncapsulation result =
                    (SecretKeyWithEncapsulation) keyGen.generateKey();

            return new EncapsulationResult(
                    Base64.getEncoder().encodeToString(result.getEncoded()),
                    Base64.getEncoder().encodeToString(result.getEncapsulation())
            );
        } catch (Exception e) {
            throw new CryptoException("ML-KEM encapsulation failed: " + e.getMessage(), e);
        }
    }

    // Recipient side: recovers the SAME shared secret using their private
    // key and the encapsulation received from the sender.
    public String decapsulate(String privateKeyBase64, String encapsulationBase64) {

        PrivateKey privateKey = decodePrivateKey(privateKeyBase64);
        byte[] encapsulation = Base64.getDecoder().decode(encapsulationBase64);

        try {
            KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITHM, PROVIDER);
            keyGen.init(new KEMExtractSpec(privateKey, encapsulation, "AES", SHARED_SECRET_BITS));

            SecretKeyWithEncapsulation result =
                    (SecretKeyWithEncapsulation) keyGen.generateKey();

            return Base64.getEncoder().encodeToString(result.getEncoded());
        } catch (Exception e) {
            // Deliberately generic, same principle as RSA/AES services:
            // don't tell a caller whether the key or encapsulation was
            // the specific problem.
            throw new CryptoException("ML-KEM decapsulation failed: invalid key or encapsulation");
        }
    }

    private PublicKey decodePublicKey(String base64Key) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64Key);
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance(ALGORITHM, PROVIDER).generatePublic(spec);
        } catch (Exception e) {
            throw new CryptoException("Invalid ML-KEM public key");
        }
    }

    private PrivateKey decodePrivateKey(String base64Key) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64Key);
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance(ALGORITHM, PROVIDER).generatePrivate(spec);
        } catch (Exception e) {
            throw new CryptoException("Invalid ML-KEM private key");
        }
    }
}
