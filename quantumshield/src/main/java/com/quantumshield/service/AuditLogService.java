package com.quantumshield.service;

import org.springframework.stereotype.Service;

import com.quantumshield.entity.AuditLog;
import com.quantumshield.repository.AuditLogRepository;

@Service
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;

    public AuditLogService(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    public void record(String email, String action, boolean success, String ipAddress, String details) {
        AuditLog log = new AuditLog();
        log.setEmail(email);
        log.setAction(action);
        log.setSuccess(success);
        log.setIpAddress(ipAddress);
        log.setDetails(details);

        auditLogRepository.save(log);
    }
}
