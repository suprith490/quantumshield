package com.quantumshield.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDateTime;
import java.util.Optional;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import com.quantumshield.dto.LoginRequest;
import com.quantumshield.dto.LoginResponse;
import com.quantumshield.dto.RegisterRequest;
import com.quantumshield.dto.RegisterResponse;
import com.quantumshield.entity.User;
import com.quantumshield.exception.InvalidCredentialsException;
import com.quantumshield.exception.InvalidRoleException;
import com.quantumshield.exception.ResourceAlreadyExistsException;
import com.quantumshield.repository.UserRepository;
import com.quantumshield.security.JwtService;
import com.quantumshield.security.OtpService;

/**
 * Module 15 — UserService, tested with Mockito.
 *
 * WHAT MOCKING IS AND WHY IT IS USED HERE
 * UserService depends on six collaborators: a database repository, a
 * password encoder, a JWT issuer, and three more services. Testing the
 * REGISTRATION AND LOGIN RULES should not require a running database, so
 * each collaborator is replaced by a mock — a stand-in object that records
 * the calls made to it and returns whatever we tell it to.
 *
 * That buys three things:
 *   1. Speed. No database, no Spring context; the class runs in milliseconds.
 *   2. Isolation. A failure here means UserService's logic is wrong, not
 *      that Postgres was down or a JWT secret was misconfigured. A test that
 *      can fail for five unrelated reasons is a test nobody trusts.
 *   3. Reachable edge cases. "The database already contains this email" is
 *      one line of stubbing, versus real setup and cleanup.
 *
 * THE TWO ANNOTATIONS
 *   @Mock        — create a fake of this type
 *   @InjectMocks — construct the real UserService, passing the mocks into
 *                  its constructor
 *
 * @InjectMocks works here precisely BECAUSE UserService uses constructor
 * injection. Mockito can see what the class requires and supply it. This is
 * the practical reason the project's coding rules ban field injection.
 */
@ExtendWith(MockitoExtension.class)
class UserServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private JwtService jwtService;
    @Mock private RefreshTokenService refreshTokenService;
    @Mock private OtpService otpService;
    @Mock private AuditLogService auditLogService;

    @InjectMocks private UserService userService;

    // ===================== Registration ==============================

    @Test
    @DisplayName("registering a new user hashes the password and saves them")
    void registerSavesUserWithHashedPassword() {
        RegisterRequest request = registerRequest("Asha", "asha@quantumshield.com", "plaintext123", "STUDENT");

        when(userRepository.existsByEmail("asha@quantumshield.com")).thenReturn(false);
        when(passwordEncoder.encode("plaintext123")).thenReturn("$2a$10$hashedvalue");
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> {
            User saved = invocation.getArgument(0);
            // The User entity deliberately exposes no setId() — the database
            // assigns the primary key via @GeneratedValue, so application code
            // has no business setting it. That is good design, and it means a
            // test that needs to simulate "the database assigned id 1" has to
            // reach past the public API. ReflectionTestUtils is Spring's
            // sanctioned tool for exactly this: it writes the private field
            // directly, without forcing us to widen the entity's API just to
            // make it testable.
            ReflectionTestUtils.setField(saved, "id", 1L);
            return saved;
        });

        RegisterResponse response = userService.register(request);

        assertThat(response.getEmail()).isEqualTo("asha@quantumshield.com");
        assertThat(response.getId()).isEqualTo(1L);

        // An ArgumentCaptor grabs the object that was actually passed to
        // save(), so we can inspect it. This is how you assert on a side
        // effect rather than a return value.
        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        User persisted = captor.getValue();

        // THE ASSERTION THAT MATTERS MOST IN THIS FILE. The stored password
        // must never be the plaintext. If this ever fails, a database leak
        // hands the attacker every user's actual password — and because
        // people reuse passwords, their email and banking accounts too.
        assertThat(persisted.getPassword()).isEqualTo("$2a$10$hashedvalue");
        assertThat(persisted.getPassword()).isNotEqualTo("plaintext123");
    }

    @Test
    @DisplayName("registering an email that already exists is rejected")
    void registerRejectsDuplicateEmail() {
        RegisterRequest request = registerRequest("Ravi", "taken@quantumshield.com", "password123", "STUDENT");

        when(userRepository.existsByEmail("taken@quantumshield.com")).thenReturn(true);

        assertThatThrownBy(() -> userService.register(request))
                .isInstanceOf(ResourceAlreadyExistsException.class)
                .hasMessageContaining("already exists");

        // Nothing may be written when validation fails. verify(...never())
        // is how you assert that something did NOT happen — just as important
        // as asserting that it did.
        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    @DisplayName("a user cannot register themselves as ADMIN")
    void registerRejectsSelfAssignedAdminRole() {
        RegisterRequest request = registerRequest("Mallory", "mallory@evil.com", "password123", "ADMIN");

        when(userRepository.existsByEmail("mallory@evil.com")).thenReturn(false);

        // PRIVILEGE ESCALATION, PREVENTED. The role arrives in a JSON body
        // the client fully controls, so anyone could POST "role":"ADMIN".
        // Only STUDENT and RESEARCHER are self-assignable; admin accounts are
        // provisioned out of band. The general rule: never let the client
        // choose its own privilege level.
        assertThatThrownBy(() -> userService.register(request))
                .isInstanceOf(InvalidRoleException.class);

        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    @DisplayName("an omitted role defaults to STUDENT")
    void registerDefaultsToStudentRole() {
        RegisterRequest request = registerRequest("Neha", "neha@quantumshield.com", "password123", null);

        when(userRepository.existsByEmail(anyString())).thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("$2a$10$hash");
        when(userRepository.save(any(User.class))).thenAnswer(i -> i.getArgument(0));

        userService.register(request);

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());

        // Secure default: the LEAST privileged role, not the most.
        assertThat(captor.getValue().getRole()).isEqualTo("STUDENT");
    }

    @Test
    @DisplayName("role matching is case-insensitive")
    void registerAcceptsLowercaseRole() {
        RegisterRequest request = registerRequest("Sam", "sam@quantumshield.com", "password123", "researcher");

        when(userRepository.existsByEmail(anyString())).thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("$2a$10$hash");
        when(userRepository.save(any(User.class))).thenAnswer(i -> i.getArgument(0));

        userService.register(request);

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        assertThat(captor.getValue().getRole()).isEqualTo("RESEARCHER");
    }

    // ========================== Login =================================

    @Test
    @DisplayName("valid credentials return an access token and a refresh token")
    void loginReturnsTokensForValidCredentials() {
        User user = existingUser("valid@quantumshield.com", "$2a$10$storedhash", "STUDENT");

        when(userRepository.findByEmail("valid@quantumshield.com")).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("correct-password", "$2a$10$storedhash")).thenReturn(true);
        when(userRepository.save(any(User.class))).thenAnswer(i -> i.getArgument(0));
        when(jwtService.generateToken("valid@quantumshield.com", "STUDENT")).thenReturn("access.jwt.token");
        when(refreshTokenService.createRefreshToken(user)).thenReturn("refresh-token-value");

        LoginResponse response = userService.login(loginRequest("valid@quantumshield.com", "correct-password"));

        assertThat(response.getToken()).isEqualTo("access.jwt.token");
        assertThat(response.getRefreshToken()).isEqualTo("refresh-token-value");

        verify(auditLogService).record(eq("valid@quantumshield.com"), eq("LOGIN_SUCCESS"),
                eq(true), anyString(), any());
    }

    @Test
    @DisplayName("an unknown email is rejected with the same message as a wrong password")
    void loginRejectsUnknownEmail() {
        when(userRepository.findByEmail("ghost@quantumshield.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> userService.login(loginRequest("ghost@quantumshield.com", "whatever")))
                // USER ENUMERATION, PREVENTED. The message is deliberately
                // identical to the wrong-password case. If it said "no such
                // account", an attacker could feed in a list of emails and
                // learn which are registered — valuable for targeted phishing
                // and for narrowing a credential-stuffing attack.
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid Email or Password");
    }

    @Test
    @DisplayName("a wrong password is rejected and counted as a failed attempt")
    void loginRejectsWrongPassword() {
        User user = existingUser("valid@quantumshield.com", "$2a$10$storedhash", "STUDENT");

        when(userRepository.findByEmail("valid@quantumshield.com")).thenReturn(Optional.of(user));
        when(passwordEncoder.matches("wrong-password", "$2a$10$storedhash")).thenReturn(false);

        assertThatThrownBy(() -> userService.login(loginRequest("valid@quantumshield.com", "wrong-password")))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid Email or Password");

        // The failure counter must be persisted, or the lockout can never
        // trigger — attempts would reset on every request.
        assertThat(user.getFailedLoginAttempts()).isEqualTo(1);
        verify(userRepository).save(user);
        verify(jwtService, never()).generateToken(anyString(), anyString());
    }

    @Test
    @DisplayName("the fifth consecutive failure locks the account")
    void fifthFailedAttemptLocksAccount() {
        User user = existingUser("target@quantumshield.com", "$2a$10$storedhash", "STUDENT");
        user.setFailedLoginAttempts(4); // already four failures on record

        when(userRepository.findByEmail("target@quantumshield.com")).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(anyString(), anyString())).thenReturn(false);

        assertThatThrownBy(() -> userService.login(loginRequest("target@quantumshield.com", "guess-5")))
                .isInstanceOf(InvalidCredentialsException.class);

        // THIS is what actually stops a brute-force attack. Rate limiting
        // slows an attacker down; account lockout stops them outright on a
        // targeted account, no matter how patiently they send requests.
        assertThat(user.getFailedLoginAttempts()).isEqualTo(5);
        assertThat(user.getLockedUntil()).isNotNull();
        assertThat(user.getLockedUntil()).isAfter(LocalDateTime.now());
    }

    @Test
    @DisplayName("a locked account is refused before the password is even checked")
    void lockedAccountIsRefusedWithoutCheckingPassword() {
        User user = existingUser("locked@quantumshield.com", "$2a$10$storedhash", "STUDENT");
        user.setLockedUntil(LocalDateTime.now().plusMinutes(10));

        when(userRepository.findByEmail("locked@quantumshield.com")).thenReturn(Optional.of(user));

        assertThatThrownBy(() -> userService.login(loginRequest("locked@quantumshield.com", "correct-password")))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessageContaining("locked");

        // Subtle but important: the password is never compared. If it were,
        // a locked-out attacker could still use the different error messages
        // to test guesses and discover the correct password, ready for the
        // moment the lock expires — defeating the point of locking.
        verify(passwordEncoder, never()).matches(anyString(), anyString());
    }

    @Test
    @DisplayName("a successful login clears the failure counter")
    void successfulLoginResetsFailureCounter() {
        User user = existingUser("recovered@quantumshield.com", "$2a$10$storedhash", "STUDENT");
        user.setFailedLoginAttempts(3);

        when(userRepository.findByEmail("recovered@quantumshield.com")).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(anyString(), anyString())).thenReturn(true);
        when(userRepository.save(any(User.class))).thenAnswer(i -> i.getArgument(0));
        when(jwtService.generateToken(anyString(), anyString())).thenReturn("token");
        when(refreshTokenService.createRefreshToken(any(User.class))).thenReturn("refresh");

        userService.login(loginRequest("recovered@quantumshield.com", "correct-password"));

        // Failures must not accumulate across unrelated sessions — otherwise
        // three typos last week plus two today would lock out a legitimate
        // user for no good reason.
        assertThat(user.getFailedLoginAttempts()).isZero();
        assertThat(user.getLockedUntil()).isNull();
    }

    // ===================== Logout / refresh ===========================

    @Test
    @DisplayName("logout revokes the refresh token server-side")
    void logoutRevokesRefreshToken() {
        userService.logout("some-refresh-token");

        // An access token cannot be un-issued — it stays valid until it
        // expires. So "logging out" means revoking the REFRESH token, which
        // IS stored server-side. The stolen access token then dies of old
        // age within 15 minutes and cannot be renewed.
        verify(refreshTokenService).logout("some-refresh-token");
    }

    // ========================= helpers ================================

    private RegisterRequest registerRequest(String name, String email, String password, String role) {
        RegisterRequest request = new RegisterRequest();
        request.setName(name);
        request.setEmail(email);
        request.setPassword(password);
        request.setRole(role);
        return request;
    }

    private LoginRequest loginRequest(String email, String password) {
        LoginRequest request = new LoginRequest();
        request.setEmail(email);
        request.setPassword(password);
        return request;
    }

    private User existingUser(String email, String hashedPassword, String role) {
        User user = new User();
        user.setName("Test User");
        user.setEmail(email);
        user.setPassword(hashedPassword);
        user.setRole(role);
        return user;
    }
}
