package com.quantumshield.crypto;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import org.springframework.stereotype.Service;

import com.quantumshield.exception.CryptoException;

/**
 * ECC digital signatures (ECDSA over the P-256 / secp256r1 curve). This is
 * the classical elliptic-curve counterpart to RsaService's sign()/verify()
 * and MlDsaService's sign()/verify() -- same job (prove authenticity,
 * detect tampering), different math.
 *
 * WHY THIS MATTERS FOR THE RESEARCH MODULE: this is what makes the
 * "classical vs post-quantum" comparison actually fair. RSA-2048 and
 * ECC-P256 target roughly the same *classical* security level (~112-bit),
 * but ECC keys and signatures are dramatically smaller and faster to
 * generate -- that's WHY the industry moved from RSA to ECC well before
 * post-quantum crypto was a concern. ML-DSA then adds a THIRD data point:
 * quantum-safe, but at a real cost in key/signature size compared to
 * either classical option. Benchmarking all three side by side tells that
 * whole story with real numbers instead of asserting it.
 *
 * No new dependency needed -- unlike ML-KEM/ML-DSA, standard elliptic
 * curves are built into the JDK itself (part of the SunEC provider),
 * so this uses plain java.security, no Bouncy Castle.
 */
@Service
public class EccService {

    private static final String KEY_ALGORITHM = "EC";
    private static final String CURVE = "secp256r1"; // a.k.a. P-256 / NIST P-256
    private static final String SIGNATURE_ALGORITHM = "SHA256withECDSA";

    private final SecureRandom secureRandom = new SecureRandom();

    public record KeyPairResult(String publicKeyBase64, String privateKeyBase64) {}

    public KeyPairResult generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KEY_ALGORITHM);
            generator.initialize(new ECGenParameterSpec(CURVE), secureRandom);
            KeyPair keyPair = generator.generateKeyPair();

            return new KeyPairResult(
                    Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()),
                    Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded())
            );
        } catch (Exception e) {
            throw new CryptoException("ECC key pair generation failed: " + e.getMessage(), e);
        }
    }

    public String sign(String message, String privateKeyBase64) {

        PrivateKey privateKey = decodePrivateKey(privateKeyBase64);

        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.initSign(privateKey, secureRandom);
            signature.update(message.getBytes(StandardCharsets.UTF_8));

            byte[] signatureBytes = signature.sign();
            return Base64.getEncoder().encodeToString(signatureBytes);

        } catch (Exception e) {
            throw new CryptoException("ECC signing failed: " + e.getMessage(), e);
        }
    }

    // Returns false on a bad/mismatched signature rather than throwing --
    // an invalid signature is an expected, normal outcome of a verify
    // call, not a server error. Same convention as RsaService/MlDsaService.
    public boolean verify(String message, String signatureBase64, String publicKeyBase64) {

        PublicKey publicKey = decodePublicKey(publicKeyBase64);

        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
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
            return KeyFactory.getInstance(KEY_ALGORITHM).generatePublic(spec);
        } catch (Exception e) {
            throw new CryptoException("Invalid ECC public key");
        }
    }

    private PrivateKey decodePrivateKey(String base64Key) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(base64Key);
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance(KEY_ALGORITHM).generatePrivate(spec);
        } catch (Exception e) {
            throw new CryptoException("Invalid ECC private key");
        }
    }
}
