package com.quantumshield.service;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.quantumshield.dto.LoginRequest;
import com.quantumshield.dto.LoginResponse;
import com.quantumshield.dto.RegisterRequest;
import com.quantumshield.dto.RegisterResponse;
import com.quantumshield.dto.otp.EmailOnlyRequest;
import com.quantumshield.dto.otp.ResetPasswordRequest;
import com.quantumshield.dto.otp.VerifyEmailRequest;
import com.quantumshield.entity.User;
import java.util.Set;

import com.quantumshield.exception.InvalidCredentialsException;
import com.quantumshield.exception.InvalidRoleException;
import com.quantumshield.exception.ResourceAlreadyExistsException;
import com.quantumshield.repository.UserRepository;
import com.quantumshield.security.JwtService;
import com.quantumshield.security.OtpService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Service
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    // ADMIN is deliberately excluded — never assignable through public
    // registration. Provisioned directly via the database or by an
    // existing admin through a future admin-only endpoint.
    private static final Set<String> SELF_ASSIGNABLE_ROLES = Set.of("STUDENT", "RESEARCHER");
    private static final String DEFAULT_ROLE = "STUDENT";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final OtpService otpService;
    private final AuditLogService auditLogService;

    public UserService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       JwtService jwtService,
                       RefreshTokenService refreshTokenService,
                       OtpService otpService,
                       AuditLogService auditLogService) {

        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.otpService = otpService;
        this.auditLogService = auditLogService;
    }

    // Register User
    public RegisterResponse register(RegisterRequest request) {

        if (userRepository.existsByEmail(request.getEmail())) {
            throw new ResourceAlreadyExistsException("Email already exists");
        }

        String requestedRole = request.getRole() == null
                ? DEFAULT_ROLE
                : request.getRole().toUpperCase();

        if (!SELF_ASSIGNABLE_ROLES.contains(requestedRole)) {
            throw new InvalidRoleException(
                    "Role must be one of: " + SELF_ASSIGNABLE_ROLES);
        }

        User user = new User();

        user.setName(request.getName());
        user.setEmail(request.getEmail());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole(requestedRole);

        User savedUser = userRepository.save(user);

        return new RegisterResponse(
                savedUser.getId(),
                savedUser.getName(),
                savedUser.getEmail(),
                "User Registered Successfully"
        );
    }

    // Login User
    public LoginResponse login(LoginRequest request) {

        String ip = getClientIp();

        User user = userRepository.findByEmail(request.getEmail())
                .orElseGet(() -> {
                    auditLogService.record(request.getEmail(), "LOGIN_FAILURE", false, ip, "No account with this email");
                    throw new InvalidCredentialsException("Invalid Email or Password");
                });

        // Locked accounts are refused BEFORE the password is even checked —
        // otherwise a locked-out attacker could still use login attempts
        // to probe whether a guessed password is correct, defeating the
        // point of the lockout.
        if (user.getLockedUntil() != null && java.time.LocalDateTime.now().isBefore(user.getLockedUntil())) {
            auditLogService.record(user.getEmail(), "LOGIN_BLOCKED", false, ip,
                    "Account locked until " + user.getLockedUntil());
            throw new InvalidCredentialsException(
                    "Account temporarily locked due to repeated failed logins. Try again later.");
        }

        boolean matches = passwordEncoder.matches(
                request.getPassword(),
                user.getPassword());

        if (!matches) {
            registerFailedLogin(user);
            auditLogService.record(user.getEmail(), "LOGIN_FAILURE", false, ip,
                    "Wrong password (" + user.getFailedLoginAttempts() + " consecutive failures)");
            throw new InvalidCredentialsException("Invalid Email or Password");
        }

        // Successful login clears the failure count — attempts don't
        // accumulate across separate, unrelated login sessions.
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        String token = jwtService.generateToken(user.getEmail(), user.getRole());
        String refreshToken = refreshTokenService.createRefreshToken(user);

        auditLogService.record(user.getEmail(), "LOGIN_SUCCESS", true, ip, null);

        return new LoginResponse(
                token,
                refreshToken,
                "Login Successful"
        );
    }

    // After MAX_FAILED_ATTEMPTS consecutive wrong passwords, the account is
    // locked for LOCKOUT_MINUTES — this is what actually stops a brute-force
    // script from trying millions of passwords, regardless of how fast it
    // can send requests.
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final int LOCKOUT_MINUTES = 15;

    private void registerFailedLogin(User user) {
        int attempts = user.getFailedLoginAttempts() + 1;
        user.setFailedLoginAttempts(attempts);

        if (attempts >= MAX_FAILED_ATTEMPTS) {
            user.setLockedUntil(java.time.LocalDateTime.now().plusMinutes(LOCKOUT_MINUTES));
            auditLogService.record(user.getEmail(), "ACCOUNT_LOCKED", false, getClientIp(),
                    "Locked for " + LOCKOUT_MINUTES + " minutes after " + attempts + " failed attempts");
        }

        userRepository.save(user);
    }

    // Reads the caller's IP off the current HTTP request. Falls back to
    // "unknown" outside a web request context (e.g. a unit test calling
    // login() directly) rather than throwing.
    private String getClientIp() {
        try {
            jakarta.servlet.http.HttpServletRequest req =
                    ((org.springframework.web.context.request.ServletRequestAttributes)
                            org.springframework.web.context.request.RequestContextHolder.currentRequestAttributes())
                            .getRequest();

            String forwardedFor = req.getHeader("X-Forwarded-For");
            return (forwardedFor != null && !forwardedFor.isBlank())
                    ? forwardedFor.split(",")[0].trim()
                    : req.getRemoteAddr();
        } catch (Exception e) {
            return "unknown";
        }
    }

    // Exchanges a valid refresh token for a new access token AND a new
    // refresh token (rotation). The old refresh token is revoked as part
    // of this call — the client must store the new one and discard the old.
    public LoginResponse refreshAccessToken(String rawRefreshToken) {

        RefreshTokenService.RotationResult result = refreshTokenService.rotate(rawRefreshToken);

        String newAccessToken = jwtService.generateToken(
                result.user().getEmail(), result.user().getRole());

        return new LoginResponse(
                newAccessToken,
                result.newRawRefreshToken(),
                "Access token refreshed"
        );
    }

    // Called on logout: revokes the entire refresh token family so no
    // token descended from this login can be used again.
    public void logout(String rawRefreshToken) {
        refreshTokenService.logout(rawRefreshToken);
    }

    // --- Email verification ---

    // SECURITY NOTE: whether or not this email exists in the database,
    // we return the exact same response either way. If we said "user not
    // found" for unknown emails, an attacker could feed in a list of
    // emails and use the different responses to discover which ones are
    // registered (user enumeration). Silently no-op-ing on unknown emails
    // costs us nothing, since only the real owner can ever read the OTP.
    public void sendEmailVerificationOtp(EmailOnlyRequest request) {
        userRepository.findByEmail(request.getEmail()).ifPresent(user -> {
            String otp = otpService.issueOtp(user, OtpService.PURPOSE_VERIFY_EMAIL);
            userRepository.save(user);

            // Stand-in for a real email/SMS provider (e.g. Spring Mail + SMTP,
            // or an SNS/Twilio integration). Logging it is enough to develop
            // and test the whole flow without needing real credentials yet.
            log.info("[QuantumShield] Email verification OTP for {}: {}", user.getEmail(), otp);
        });
    }

    public void verifyEmail(VerifyEmailRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new InvalidCredentialsException("Invalid Email or Password"));

        otpService.verifyOtp(user, request.getOtp(), OtpService.PURPOSE_VERIFY_EMAIL);
        user.setEmailVerified(true);
        userRepository.save(user);

        auditLogService.record(user.getEmail(), "EMAIL_VERIFIED", true, getClientIp(), null);
    }

    // --- Forgot / reset password ---

    public void forgotPassword(EmailOnlyRequest request) {
        userRepository.findByEmail(request.getEmail()).ifPresent(user -> {
            String otp = otpService.issueOtp(user, OtpService.PURPOSE_RESET_PASSWORD);
            userRepository.save(user);

            log.info("[QuantumShield] Password reset OTP for {}: {}", user.getEmail(), otp);
        });
    }

    public void resetPassword(ResetPasswordRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new InvalidCredentialsException("Invalid Email or Password"));

        otpService.verifyOtp(user, request.getOtp(), OtpService.PURPOSE_RESET_PASSWORD);

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

        // Defense in depth: if a password was compromised badly enough to
        // need a reset, any refresh tokens issued under the old password
        // should not be trusted to still represent the legitimate owner.
        refreshTokenService.revokeAllForUser(user);

        auditLogService.record(user.getEmail(), "PASSWORD_RESET", true, getClientIp(), null);
    }
}