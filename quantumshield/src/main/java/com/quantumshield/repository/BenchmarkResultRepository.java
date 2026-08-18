package com.quantumshield.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.quantumshield.entity.BenchmarkResult;

public interface BenchmarkResultRepository extends JpaRepository<BenchmarkResult, Long> {

    List<BenchmarkResult> findAllByOrderByTimestampDesc();

    List<BenchmarkResult> findByAlgorithmOrderByTimestampDesc(String algorithm);
}
