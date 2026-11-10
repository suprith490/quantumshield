package com.quantumshield.crypto;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.springframework.stereotype.Service;

import com.quantumshield.exception.CryptoException;

/**
 * ML-DSA-65 (FIPS 204) via Bouncy Castle — the quantum-safe replacement for
 * RsaService's sign()/verify(). Notice the shape is identical to the RSA
 * version; only the algorithm name and provider change. That's the JCA
 * design working as intended — see teaching notes for why the KEY/SIGNATURE
 * SIZES are the real migration cost, not the code itself.
 */
@Service
public class MlDsaService {

    private static final String ALGORITHM = "ML-DSA";
    private static final String PROVIDER = "BC";

    private final SecureRandom secureRandom = new SecureRandom();

    public record KeyPairResult(String publicKeyBase64, String privateKeyBase64) {}

    public KeyPairResult generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM, PROVIDER);
            // ML-DSA-65 targets security category 3 (~192-bit) — NIST's
            // recommended default, mirroring our ML-KEM-768 choice.
            // ML-DSA-44 is lighter/faster, ML-DSA-87 is more conservative.
            generator.initialize(MLDSAParameterSpec.ml_dsa_65, secureRandom);
            KeyPair keyPair = generator.generateKeyPair();

            return new KeyPairResult(
                    Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()),
                    Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded())
            );
        } catch (Exception e) {
            throw new CryptoException("ML-DSA key pair generation failed: " + e.getMessage(), e);
        }
    }

    public String sign(String message, String privateKeyBase64) {

        PrivateKey privateKey = decodePrivateKey(privateKeyBase64);

        try {
            Signature signature = Signature.getInstance(ALGORITHM, PROVIDER);
            signature.initSign(privateKey, secureRandom);
            signature.update(message.getBytes(StandardCharsets.UTF_8));

            byte[] signatureBytes = signature.sign();
            return Base64.getEncoder().encodeToString(signatureBytes);

        } catch (Exception e) {
            throw new CryptoException("ML-DSA signing failed: " + e.getMessage(), e);
        }
    }

    // Returns false rather than throwing on a bad signature — same
    // reasoning as RsaService.verify(): a mismatch is a normal, expected
    // outcome of this check, not a server-side failure.
    public boolean verify(String message, String signatureBase64, String publicKeyBase64) {

        PublicKey publicKey = decodePublicKey(publicKeyBase64);

        try {
            Signature signature = Signature.getInstance(ALGORITHM, PROVIDER);
            signature.initVerify(publicKey);
            signature.update(message.getBytes(StandardCharsets.UTF_8));

            byte[] signatureBytes = Base64.getDecoder().decode(signatureBase64);
            return signature.verify(signatureBytes);

        } catch (Exception e) {
            return false;
        }
    }

    private PublicKey decodePublicKey(String base64Key) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64Key);
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance(ALGORITHM, PROVIDER).generatePublic(spec);
        } catch (Exception e) {
            throw new CryptoException("Invalid ML-DSA public key");
        }
    }

    private PrivateKey decodePrivateKey(String base64Key) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64Key);
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance(ALGORITHM, PROVIDER).generatePrivate(spec);
        } catch (Exception e) {
            throw new CryptoException("Invalid ML-DSA private key");
        }
    }
}
