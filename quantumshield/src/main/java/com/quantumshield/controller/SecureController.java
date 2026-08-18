package com.quantumshield.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/secure")
public class SecureController {

    // Any authenticated user, regardless of role — protected only by the
    // .anyRequest().authenticated() rule in SecurityConfig.
    @GetMapping("/hello")
    public String hello() {
        return "Welcome to QuantumShield Secure API";
    }

    // Method-level RBAC: fine-grained, evaluated before this method body runs.
    // Use this style when a restriction belongs to one specific endpoint
    // rather than an entire URL subtree.
    @PreAuthorize("hasAnyRole('RESEARCHER', 'ADMIN')")
    @GetMapping("/researcher-data")
    public String researcherData() {
        return "Restricted to RESEARCHER and ADMIN roles.";
    }
}