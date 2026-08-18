package com.quantumshield.monitoring;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import com.quantumshield.entity.OperationLog;
import com.quantumshield.repository.OperationLogRepository;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Module 8 (Monitoring): rather than adding an OperationLogService.log(...)
 * call inside every single crypto/threat controller method (repetitive,
 * and easy to forget on the next new endpoint), this interceptor hooks
 * into Spring MVC's request lifecycle once and logs any matching request
 * automatically. This is the "cross-cutting concern" pattern -- logging,
 * auditing, and metrics are the textbook examples of behaviour that
 * belongs OUTSIDE individual business logic, not copy-pasted into it.
 *
 * Registered only for /crypto/**, /threat/**, and /research/benchmark/**
 * in WebMvcConfig -- auth endpoints already have their own AuditLog
 * mechanism, and there's no reason to double-log them here.
 */
@Component
public class OperationLoggingInterceptor implements HandlerInterceptor {

    private static final String START_TIME_ATTRIBUTE = "qs_operation_start_ns";

    private final OperationLogRepository operationLogRepository;

    public OperationLoggingInterceptor(OperationLogRepository operationLogRepository) {
        this.operationLogRepository = operationLogRepository;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        request.setAttribute(START_TIME_ATTRIBUTE, System.nanoTime());
        return true;
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response,
                                 Object handler, Exception ex) {

        long startNs = (long) request.getAttribute(START_TIME_ATTRIBUTE);
        long durationMs = (System.nanoTime() - startNs) / 1_000_000;

        String path = request.getRequestURI();
        String[] algorithmAndOperation = deriveAlgorithmAndOperation(path);

        OperationLog log = new OperationLog();
        log.setEmail(currentUserEmail());
        log.setAlgorithm(algorithmAndOperation[0]);
        log.setOperationType(algorithmAndOperation[1]);
        log.setPath(path);
        log.setHttpMethod(request.getMethod());
        log.setStatusCode(response.getStatus());
        log.setDurationMs(durationMs);
        log.setIpAddress(resolveClientIp(request));

        operationLogRepository.save(log);
    }

    private String currentUserEmail() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return (auth != null && auth.isAuthenticated()) ? auth.getName() : "anonymous";
    }

    private String resolveClientIp(HttpServletRequest request) {
        String forwardedFor = request.getHeader("X-Forwarded-For");
        if (forwardedFor != null && !forwardedFor.isBlank()) {
            return forwardedFor.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    // Turns a URL like /crypto/pqc/mlkem/encrypt into ["ML_KEM", "ENCRYPT"],
    // or /threat/scan-url into ["THREAT", "SCAN_URL"]. Falls back to
    // generic labels for anything that doesn't match a known shape rather
    // than throwing -- a logging concern should never be able to break
    // the actual request it's observing.
    private String[] deriveAlgorithmAndOperation(String path) {
        String[] segments = path.split("/");
        // segments[0] is always "" (path starts with /), so real parts
        // start at index 1.
        if (segments.length < 3) return new String[]{"UNKNOWN", "UNKNOWN"};

        String root = segments[1]; // "crypto", "threat", "research"

        if ("crypto".equals(root)) {
            if ("pqc".equals(segments[2]) && segments.length >= 5) {
                return new String[]{segments[3].toUpperCase(), toOperation(segments[4])};
            }
            if (segments.length >= 4) {
                return new String[]{segments[2].toUpperCase(), toOperation(segments[3])};
            }
            return new String[]{segments[2].toUpperCase(), "UNKNOWN"};
        }

        if ("threat".equals(root)) {
            return new String[]{"THREAT", toOperation(segments[2])};
        }

        if ("research".equals(root) && segments.length >= 4) {
            return new String[]{"BENCHMARK", toOperation(segments[3])};
        }

        return new String[]{root.toUpperCase(), "UNKNOWN"};
    }

    private String toOperation(String lastSegment) {
        return lastSegment.toUpperCase().replace('-', '_');
    }
}
