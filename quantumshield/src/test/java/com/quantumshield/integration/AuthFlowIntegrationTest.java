package com.quantumshield.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
// Spring Boot 4 moved this out of ...boot.test.autoconfigure.web.servlet
// and into the dedicated spring-boot-webmvc-test module. If you are
// following an older tutorial, this import is the line that will not
// resolve — the annotation itself works exactly as before.
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Module 15 — INTEGRATION tests for the whole authentication flow.
 *
 * HOW THIS DIFFERS FROM THE UNIT TESTS, AND WHY BOTH EXIST
 * UserServiceTest mocked every collaborator to test rules in isolation.
 * This class mocks NOTHING. @SpringBootTest starts the real application:
 * real controllers, real security filter chain, real JWT signing, real
 * Hibernate against an in-memory H2 database.
 *
 * That matters because unit tests cannot catch an entire category of bug —
 * the wiring. A missing @Valid, a URL left out of SecurityConfig's permit
 * list, a filter registered in the wrong order, a DTO field Jackson cannot
 * deserialise: every one of those passes unit tests and breaks in
 * production. Only sending a real HTTP request finds them.
 *
 * The trade is speed: this class takes seconds where the unit tests took
 * milliseconds. Hence the testing pyramid — many unit tests, few of these.
 *
 * MockMvc sends requests through the full Spring MVC stack without opening
 * a real network socket, so there is no port to conflict with and no
 * flakiness from timing.
 *
 * NOTE ON X-Forwarded-For: RateLimitFilter counts requests per client IP.
 * Every MockMvc request would otherwise appear to come from the same
 * address, so the whole suite would share one 60-requests-per-minute
 * budget. Giving each test class a distinct forwarded IP keeps them
 * independent — the same header NGINX sets in production.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AuthFlowIntegrationTest {

    private static final String TEST_IP = "203.0.113.10";

    @Autowired private MockMvc mockMvc;

    // Constructed directly rather than @Autowired. Spring Boot 4 only
    // publishes an ObjectMapper bean when the Jackson starter is present,
    // and this project declares jackson-databind directly instead. We only
    // need it here to read fields out of JSON responses, so a plain instance
    // is both sufficient and one less piece of context coupling.
    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    @DisplayName("register → login → call a protected endpoint → refresh the token")
    void fullHappyPathFlow() throws Exception {
        String email = "flow-" + System.nanoTime() + "@quantumshield.com";

        // ---------- 1. Register ----------
        mockMvc.perform(post("/users/register")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "Integration Test User",
                                  "email": "%s",
                                  "password": "SecurePass123!",
                                  "role": "STUDENT"
                                }
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email))
                // The response must never echo the password back, hashed or
                // otherwise. This is what the DTO pattern buys: RegisterResponse
                // physically cannot carry a password field, so it cannot leak
                // one by accident the way returning the User entity would.
                .andExpect(jsonPath("$.password").doesNotExist());

        // ---------- 2. Log in ----------
        MvcResult loginResult = mockMvc.perform(post("/users/login")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "%s", "password": "SecurePass123!" }
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode login = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String accessToken = login.get("token").asText();
        String refreshToken = login.get("refreshToken").asText();

        // ---------- 3. Use the token on a protected endpoint ----------
        mockMvc.perform(get("/secure/hello")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk());

        // ---------- 4. Rotate the refresh token ----------
        MvcResult refreshResult = mockMvc.perform(post("/users/refresh")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "refreshToken": "%s" }
                                """.formatted(refreshToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andReturn();

        JsonNode refreshed = objectMapper.readTree(refreshResult.getResponse().getContentAsString());

        // ROTATION: refreshing issues a BRAND NEW refresh token and revokes
        // the old one, rather than reusing it. If a refresh token is ever
        // stolen, the thief and the real user cannot both keep using it —
        // the second one to try gets rejected, which both stops the attack
        // and signals that a theft occurred.
        assertThat(refreshed.get("refreshToken").asText()).isNotEqualTo(refreshToken);
    }

    @Test
    @DisplayName("a protected endpoint returns 401 without a token")
    void protectedEndpointRejectsAnonymous() throws Exception {
        mockMvc.perform(get("/secure/hello").header("X-Forwarded-For", TEST_IP))
                // 401 Unauthorized = "I do not know who you are".
                // Contrast with 403 below.
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("a garbage token returns 401, not 500")
    void malformedTokenIsRejectedCleanly() throws Exception {
        mockMvc.perform(get("/secure/hello")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer this.is.not.a.jwt"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("a STUDENT is denied admin endpoints with 403")
    void studentCannotAccessAdminEndpoints() throws Exception {
        String email = "student-" + System.nanoTime() + "@quantumshield.com";

        mockMvc.perform(post("/users/register")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "Student",
                                  "email": "%s",
                                  "password": "SecurePass123!",
                                  "role": "STUDENT"
                                }
                                """.formatted(email)))
                .andExpect(status().isOk());

        MvcResult loginResult = mockMvc.perform(post("/users/login")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "%s", "password": "SecurePass123!" }
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn();

        String token = objectMapper.readTree(loginResult.getResponse().getContentAsString())
                .get("token").asText();

        mockMvc.perform(get("/admin/dashboard")
                        .header("X-Forwarded-For", TEST_IP)
                        .header("Authorization", "Bearer " + token))
                // 403 Forbidden = "I know exactly who you are, and you still
                // may not". This is AUTHORISATION failing, not authentication.
                // Returning 401 here would wrongly suggest logging in again
                // would help. RBAC is the whole point of the distinction.
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("registering the same email twice is rejected with 409")
    void duplicateRegistrationIsRejected() throws Exception {
        String email = "dupe-" + System.nanoTime() + "@quantumshield.com";
        String body = """
                {
                  "name": "First",
                  "email": "%s",
                  "password": "SecurePass123!",
                  "role": "STUDENT"
                }
                """.formatted(email);

        mockMvc.perform(post("/users/register")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk());

        // GlobalExceptionHandler turns ResourceAlreadyExistsException into a
        // clean 409 with a JSON body — instead of a 500 and a stack trace,
        // which would both look broken and leak internal class names.
        mockMvc.perform(post("/users/register")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isConflict());
    }

    @Test
    @DisplayName("invalid registration input is rejected with 400 by @Valid")
    void validationRejectsBadInput() throws Exception {
        // Bad email format AND a password below the 6-character minimum.
        mockMvc.perform(post("/users/register")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "Bad Input",
                                  "email": "not-an-email",
                                  "password": "123",
                                  "role": "STUDENT"
                                }
                                """))
                // Bean Validation runs BEFORE any controller code, so invalid
                // data never reaches the service layer at all. Validating at
                // the boundary is what keeps business logic free of defensive
                // null/format checks.
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("logging in with a wrong password returns 401")
    void wrongPasswordIsRejected() throws Exception {
        String email = "wrongpw-" + System.nanoTime() + "@quantumshield.com";

        mockMvc.perform(post("/users/register")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "User",
                                  "email": "%s",
                                  "password": "CorrectPass123!",
                                  "role": "STUDENT"
                                }
                                """.formatted(email)))
                .andExpect(status().isOk());

        mockMvc.perform(post("/users/login")
                        .header("X-Forwarded-For", TEST_IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                { "email": "%s", "password": "WrongPassword!" }
                                """.formatted(email)))
                .andExpect(status().isUnauthorized());
    }
}
