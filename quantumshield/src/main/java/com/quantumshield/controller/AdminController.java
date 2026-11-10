package com.quantumshield.controller;

import java.time.Instant;
import java.util.Map;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.quantumshield.dto.audit.AuditLogResponse;
import com.quantumshield.entity.AuditLog;
import com.quantumshield.repository.AuditLogRepository;
import com.quantumshield.security.RateLimiter;

/**
 * Everything under /admin/** is gated at the SecurityConfig level via
 * .requestMatchers("/admin/**").hasRole("ADMIN") — no annotation needed here.
 * This is the "coarse, URL-pattern" style of RBAC: simple, but it means
 * every new endpoint you add under this path inherits the restriction
 * automatically, with no risk of forgetting an annotation.
 */
@RestController
@RequestMapping("/admin")
public class AdminController {

    private final AuditLogRepository auditLogRepository;
    private final RateLimiter rateLimiter;

    public AdminController(AuditLogRepository auditLogRepository, RateLimiter rateLimiter) {
        this.auditLogRepository = auditLogRepository;
        this.rateLimiter = rateLimiter;
    }

    @GetMapping("/dashboard")
    public String dashboard() {
        return "Welcome, admin. This is a role-restricted view.";
    }

    // Newest-first, paginated so a large log table doesn't get dumped in
    // one response. Optional ?email= filter to investigate one account.
    @GetMapping("/audit-logs")
    public Page<AuditLogResponse> auditLogs(
            @RequestParam(required = false) String email,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {

        PageRequest pageRequest = PageRequest.of(page, size);

        Page<AuditLog> logs = (email == null || email.isBlank())
                ? auditLogRepository.findAllByOrderByTimestampDesc(pageRequest)
                : auditLogRepository.findByEmailOrderByTimestampDesc(email, pageRequest);

        return logs.map(log -> new AuditLogResponse(
                log.getEmail(), log.getAction(), log.isSuccess(),
                log.getIpAddress(), log.getDetails(), log.getTimestamp()));
    }

    // IP -> the instant its block lifts. Empty map means nobody's
    // currently blocked.
    @GetMapping("/blocked-ips")
    public Map<String, Instant> blockedIps() {
        return rateLimiter.currentlyBlockedIps();
    }

    @DeleteMapping("/blocked-ips/{ip}")
    public String unblockIp(@PathVariable String ip) {
        rateLimiter.unblock(ip);
        return "Unblocked " + ip;
    }
}

