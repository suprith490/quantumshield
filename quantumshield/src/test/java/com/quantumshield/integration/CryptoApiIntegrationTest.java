package com.quantumshield.integration;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Module 15 — integration tests for the cryptography endpoints.
 *
 * Two things are being proved here that the crypto unit tests cannot:
 *
 *   1. The endpoints are actually PROTECTED. AesServiceTest proves the
 *      maths is right; it says nothing about whether an anonymous stranger
 *      can call /crypto/aes/encrypt. Only a request through the real
 *      security filter chain answers that.
 *
 *   2. The full HTTP round trip works — JSON deserialises into the DTO,
 *      the service runs, the result serialises back with the field names
 *      the frontend expects. A renamed DTO field breaks the UI while every
 *      unit test stays green; this catches it.
 */
@SpringBootTest
@AutoConfigureMockMvc
class CryptoApiIntegrationTest {

    // A different forwarded IP from AuthFlowIntegrationTest, so the two
    // classes do not share one rate-limit budget when run together.
    private static final String TEST_IP = "203.0.113.20";

    @Autowired private MockMvc mockMvc;
    private final ObjectMapper objectMapper = new ObjectMapper();

    private String accessToken;

    /**
     * Registers and logs in a fresh user before each test, then keeps the
     * token. A unique email per run keeps tests independent — reusing one
     * fixed address would make the second test fail on a duplicate, and
     * make the whole class order-dependent.
     */
    @BeforeEach
    void authenticate() throws Exception {
        String email = "crypto-" + System.nanoTime() + "@quantumshield.com";

        mockMvc.perform(post("/users/register")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "Crypto Tester",
                                  "email": "%s",
                                  "password": "SecurePass123!",
                                  "role": "RESEARCHER"
                                }
                                """.formatted(email)))
                .andExpect(status().isOk());

        MvcResult result = mockMvc.perform(post("/users/login")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "%s", "password": "SecurePass123!" }
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn();

        accessToken = objectMapper.readTree(result.getResponse().getContentAsString())
                .get("token").asText();
    }

    // ===================== Authorisation ==============================

    @Test
    @DisplayName("crypto endpoints reject anonymous callers")
    void cryptoEndpointsRequireAuthentication() throws Exception {
        // SecurityConfig ends with .anyRequest().authenticated(), so every
        // endpoint not explicitly permitted is protected by default. That
        // "deny by default" ordering is the important design choice: adding a
        // new controller cannot accidentally expose it, because you have to
        // opt IN to public access rather than remember to opt out.
        mockMvc.perform(get("/crypto/aes/generate-key").header("X-Forwarded-For", TEST_IP))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/crypto/aes/encrypt")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"plainText\":\"hello\"}"))
                .andExpect(status().isUnauthorized());
    }

    // ========================== AES ===================================

    @Test
    @DisplayName("AES: encrypt then decrypt over HTTP returns the original text")
    void aesRoundTripOverHttp() throws Exception {
        String plainText = "Integration-tested AES round trip.";

        MvcResult encryptResult = mockMvc.perform(post("/crypto/aes/encrypt")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                java.util.Map.of("plainText", plainText))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cipherText").isNotEmpty())
                .andExpect(jsonPath("$.iv").isNotEmpty())
                // The generated key is echoed back, because the server does
                // not store it. That is a deliberate design decision worth
                // being able to defend: a server that never holds the key
                // cannot leak it in a breach — but equally, a user who loses
                // it has permanently lost their data. There is no reset.
                .andExpect(jsonPath("$.key").isNotEmpty())
                .andReturn();

        JsonNode encrypted = objectMapper.readTree(encryptResult.getResponse().getContentAsString());

        mockMvc.perform(post("/crypto/aes/decrypt")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "cipherText", encrypted.get("cipherText").asText(),
                                "iv", encrypted.get("iv").asText(),
                                "key", encrypted.get("key").asText()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.plainText").value(plainText));
    }

    @Test
    @DisplayName("AES: decrypting with a wrong key returns 400, not 500")
    void aesWrongKeyReturnsBadRequest() throws Exception {
        MvcResult keyResult = mockMvc.perform(get("/crypto/aes/generate-key")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andReturn();

        String wrongKey = objectMapper.readTree(keyResult.getResponse().getContentAsString())
                .get("key").asText();

        MvcResult encryptResult = mockMvc.perform(post("/crypto/aes/encrypt")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"plainText\":\"secret\"}"))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode encrypted = objectMapper.readTree(encryptResult.getResponse().getContentAsString());

        // A wrong key is the CALLER's mistake, so it must be a 4xx. Returning
        // 500 would wrongly imply the server malfunctioned — and would hide
        // genuine server faults among routine user errors in the logs.
        mockMvc.perform(post("/crypto/aes/decrypt")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "cipherText", encrypted.get("cipherText").asText(),
                                "iv", encrypted.get("iv").asText(),
                                "key", wrongKey))))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("AES: a blank plainText is rejected by validation with 400")
    void aesValidationRejectsBlankInput() throws Exception {
        mockMvc.perform(post("/crypto/aes/encrypt")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"plainText\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors").isArray());
    }

    // ========================== RSA ===================================

    @Test
    @DisplayName("RSA: generate a key pair, then sign and verify over HTTP")
    void rsaSignAndVerifyOverHttp() throws Exception {
        MvcResult keyPairResult = mockMvc.perform(get("/crypto/rsa/generate-keypair")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicKey").isNotEmpty())
                .andExpect(jsonPath("$.privateKey").isNotEmpty())
                .andReturn();

        JsonNode keyPair = objectMapper.readTree(keyPairResult.getResponse().getContentAsString());
        String message = "This document is authentic.";

        MvcResult signResult = mockMvc.perform(post("/crypto/rsa/sign")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "message", message,
                                "privateKey", keyPair.get("privateKey").asText()))))
                .andExpect(status().isOk())
                .andReturn();

        String signature = objectMapper.readTree(signResult.getResponse().getContentAsString())
                .get("signature").asText();

        mockMvc.perform(post("/crypto/rsa/verify")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "message", message,
                                "signature", signature,
                                "publicKey", keyPair.get("publicKey").asText()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));
    }

    // ================ Post-quantum (ML-KEM) ===========================

    @Test
    @DisplayName("ML-KEM: encapsulate and decapsulate agree on the shared secret over HTTP")
    void mlKemEncapsulationOverHttp() throws Exception {
        MvcResult keyPairResult = mockMvc.perform(get("/crypto/pqc/mlkem/generate-keypair")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode keyPair = objectMapper.readTree(keyPairResult.getResponse().getContentAsString());

        MvcResult encapsulateResult = mockMvc.perform(post("/crypto/pqc/mlkem/encapsulate")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "publicKey", keyPair.get("publicKey").asText()))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode encapsulated = objectMapper.readTree(
                encapsulateResult.getResponse().getContentAsString());

        // The receiving side must derive the identical secret. This is the
        // whole point of a KEM, exercised end-to-end through the API rather
        // than just at the service layer.
        mockMvc.perform(post("/crypto/pqc/mlkem/decapsulate")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(java.util.Map.of(
                                "privateKey", keyPair.get("privateKey").asText(),
                                "encapsulation", encapsulated.get("encapsulation").asText()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sharedSecret")
                        .value(encapsulated.get("sharedSecret").asText()));
    }

    // ========================= Hashing ================================

    @Test
    @DisplayName("Hashing: SHA-256 over HTTP matches the known digest")
    void sha256OverHttp() throws Exception {
        // "abc" is the canonical SHA-256 test vector from FIPS 180-4:
        //   ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
        // which is ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0= in Base64.
        //
        // (The empty string has an equally famous digest, but the DTO marks
        // plainText @NotBlank, so the API correctly rejects it with a 400
        // before hashing — validation doing its job.)
        mockMvc.perform(post("/crypto/hash/sha256")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                java.util.Map.of("plainText", "abc"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hash").value("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="));
    }

    @Test
    @DisplayName("Hashing: a blank plainText is rejected with 400")
    void hashValidationRejectsBlankInput() throws Exception {
        mockMvc.perform(post("/crypto/hash/sha256")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                java.util.Map.of("plainText", ""))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors[0].defaultMessage").value("plainText is required"));
    }
}
