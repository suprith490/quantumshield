package com.quantumshield.controller;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.quantumshield.dto.monitoring.AnalyticsResponse;
import com.quantumshield.dto.monitoring.OperationLogResponse;
import com.quantumshield.entity.OperationLog;
import com.quantumshield.repository.OperationLogRepository;

// Module 8 (Monitoring): "User Activity" via /my-activity, "Charts /
// Analytics" via /analytics. "Key Management" and "Encryption History"
// are both covered by the same underlying OperationLog data -- a key
// generation call and an encrypt call are both operations, distinguished
// by their operationType field, so there's no need for a separate table.
@RestController
@RequestMapping("/monitoring")
public class MonitoringController {

    private final OperationLogRepository operationLogRepository;

    public MonitoringController(OperationLogRepository operationLogRepository) {
        this.operationLogRepository = operationLogRepository;
    }

    // Any authenticated user can see their OWN activity -- no role
    // restriction needed, since it's scoped to the caller's own email
    // regardless of who they are.
    @GetMapping("/my-activity")
    public Page<OperationLogResponse> myActivity(
            Authentication authentication,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {

        Page<OperationLog> logs = operationLogRepository.findByEmailOrderByTimestampDesc(
                authentication.getName(), PageRequest.of(page, size));

        return logs.map(this::toResponse);
    }

    // Cross-user aggregate data -- gated to RESEARCHER/ADMIN, same
    // convention as SecureController's researcher-only endpoint, since
    // this reveals platform-wide usage patterns, not just the caller's own.
    @PreAuthorize("hasAnyRole('RESEARCHER', 'ADMIN')")
    @GetMapping("/analytics")
    public AnalyticsResponse analytics() {

        List<OperationLog> all = operationLogRepository.findAll();

        long total = all.size();
        long successful = all.stream().filter(l -> l.getStatusCode() < 400).count();
        double successRate = total == 0 ? 0 : Math.round((successful * 10000.0 / total)) / 100.0;

        Map<String, Long> byAlgorithm = all.stream()
                .collect(Collectors.groupingBy(OperationLog::getAlgorithm, Collectors.counting()));

        Instant sevenDaysAgo = Instant.now().minus(7, ChronoUnit.DAYS);
        DateTimeFormatter dayFormat = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);

        Map<String, Long> byDay = operationLogRepository.findByTimestampAfter(sevenDaysAgo).stream()
                .collect(Collectors.groupingBy(
                        l -> dayFormat.format(l.getTimestamp()), Collectors.counting()));

        List<AnalyticsResponse.DailyCount> requestsByDay = byDay.entrySet().stream()
                .map(e -> new AnalyticsResponse.DailyCount(e.getKey(), e.getValue()))
                .sorted(Comparator.comparing(AnalyticsResponse.DailyCount::date))
                .toList();

        return new AnalyticsResponse(total, successRate, byAlgorithm, requestsByDay);
    }

    private OperationLogResponse toResponse(OperationLog l) {
        return new OperationLogResponse(
                l.getEmail(), l.getAlgorithm(), l.getOperationType(), l.getPath(),
                l.getHttpMethod(), l.getStatusCode(), l.getDurationMs(),
                l.getIpAddress(), l.getTimestamp());
    }
}
