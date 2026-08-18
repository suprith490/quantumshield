package com.quantumshield.exception;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(ResourceAlreadyExistsException.class)
    public ResponseEntity<ApiResponse> handleEmailAlreadyExists(
            ResourceAlreadyExistsException ex) {

        ApiResponse response = new ApiResponse(
                false,
                HttpStatus.CONFLICT.value(),
                ex.getMessage()
        );

        return new ResponseEntity<>(response, HttpStatus.CONFLICT);
    }

    @ExceptionHandler(CryptoException.class)
    public ResponseEntity<ApiResponse> handleCryptoException(CryptoException ex) {

        ApiResponse response = new ApiResponse(
                false,
                HttpStatus.BAD_REQUEST.value(),
                ex.getMessage()
        );

        return new ResponseEntity<>(response, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(TokenRefreshException.class)
    public ResponseEntity<ApiResponse> handleTokenRefresh(TokenRefreshException ex) {

        ApiResponse response = new ApiResponse(
                false,
                HttpStatus.UNAUTHORIZED.value(),
                ex.getMessage()
        );

        return new ResponseEntity<>(response, HttpStatus.UNAUTHORIZED);
    }

    @ExceptionHandler(InvalidRoleException.class)
    public ResponseEntity<ApiResponse> handleInvalidRole(InvalidRoleException ex) {

        ApiResponse response = new ApiResponse(
                false,
                HttpStatus.BAD_REQUEST.value(),
                ex.getMessage()
        );

        return new ResponseEntity<>(response, HttpStatus.BAD_REQUEST);
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ApiResponse> handleInvalidCredentials(
            InvalidCredentialsException ex) {

        ApiResponse response = new ApiResponse(
                false,
                HttpStatus.UNAUTHORIZED.value(),
                ex.getMessage()
        );

        return new ResponseEntity<>(response, HttpStatus.UNAUTHORIZED);
    }

    @ExceptionHandler(InvalidOtpException.class)
    public ResponseEntity<ApiResponse> handleInvalidOtp(InvalidOtpException ex) {

        ApiResponse response = new ApiResponse(
                false,
                HttpStatus.BAD_REQUEST.value(),
                ex.getMessage()
        );

        return new ResponseEntity<>(response, HttpStatus.BAD_REQUEST);
    }

    /**
     * Turns a failed @Valid check into a 400 with per-field messages.
     *
     * WHY THIS HANDLER HAD TO EXIST (a genuine bug this project's
     * integration tests caught):
     *
     * When @Valid rejects a request body, Spring throws
     * MethodArgumentNotValidException. Normally Spring's own machinery maps
     * that to a clean 400. But the catch-all handleAllExceptions(Exception)
     * below matches EVERY exception type, including this one — and a more
     * general @ExceptionHandler will happily swallow a specific exception
     * when no more specific handler is registered. The result: posting an
     * invalid email or a 3-character password returned
     * "500 Internal Server Error", which is actively misleading. A 500 says
     * "the server is broken"; the truth was "your input was invalid", which
     * is a 400 and is the client's problem to fix.
     *
     * The lesson worth keeping: a catch-all handler is a safety net, not a
     * policy. Every exception you can anticipate deserves its own handler
     * ABOVE it, or the net quietly catches things it should have let past.
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidationErrors(
            MethodArgumentNotValidException ex) {

        // One entry per rejected field, carrying the message written in the
        // DTO's annotation (e.g. @Size(message = "Password must contain at
        // least 6 characters")). Returning all of them at once lets a form
        // highlight every problem in a single round trip, instead of the
        // user fixing one error only to discover the next.
        List<Map<String, String>> fieldErrors = ex.getBindingResult()
                .getFieldErrors()
                .stream()
                .map(error -> Map.of(
                        "field", error.getField(),
                        "defaultMessage", error.getDefaultMessage() == null
                                ? "Invalid value"
                                : error.getDefaultMessage()))
                .toList();

        // LinkedHashMap to keep the key order stable and readable in Postman.
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("status", HttpStatus.BAD_REQUEST.value());
        body.put("message", "Validation failed");
        body.put("errors", fieldErrors);

        return new ResponseEntity<>(body, HttpStatus.BAD_REQUEST);
    }

    /**
     * The safety net: anything not handled above.
     *
     * Note what it does NOT do — it does not send ex.getMessage() to the
     * client. An unexpected exception's message routinely contains internal
     * detail: SQL fragments, class and package names, file paths, sometimes
     * fragments of data. Handing that to whoever triggered the error is
     * free reconnaissance for an attacker probing for a way in.
     *
     * So the full detail goes to the SERVER LOG, where developers can read
     * it, and the client gets a generic sentence. This is the standard
     * split, and it is why production APIs feel "unhelpful" when they break:
     * the help is in the logs, deliberately.
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiResponse> handleAllExceptions(Exception ex) {

        log.error("Unhandled exception reached the global handler", ex);

        ApiResponse response = new ApiResponse(
                false,
                HttpStatus.INTERNAL_SERVER_ERROR.value(),
                "An unexpected error occurred. Please try again, or contact an administrator."
        );

        return new ResponseEntity<>(response,
                HttpStatus.INTERNAL_SERVER_ERROR);
    }
}