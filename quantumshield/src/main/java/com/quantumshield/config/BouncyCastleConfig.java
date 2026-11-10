package com.quantumshield.config;

import java.security.Security;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.context.annotation.Configuration;

import jakarta.annotation.PostConstruct;

/**
 * The JDK's built-in security providers don't include post-quantum
 * algorithms (as of this project's Java version). Bouncy Castle adds
 * ML-KEM support as an additional JCA/JCE provider — this class registers
 * it once, at application startup, so any code can request
 * KeyPairGenerator.getInstance("ML-KEM", "BC") the same way it already
 * requests "RSA" or "AES" from the JDK's own provider.
 */
@Configuration
public class BouncyCastleConfig {

    @PostConstruct
    public void registerProvider() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }
}
