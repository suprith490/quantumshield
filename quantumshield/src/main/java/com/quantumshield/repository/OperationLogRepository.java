package com.quantumshield.repository;

import java.time.Instant;
import java.util.List;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import com.quantumshield.entity.OperationLog;

public interface OperationLogRepository extends JpaRepository<OperationLog, Long> {

    Page<OperationLog> findAllByOrderByTimestampDesc(Pageable pageable);

    Page<OperationLog> findByEmailOrderByTimestampDesc(String email, Pageable pageable);

    // Used by the analytics/charts endpoint -- everything since a cutoff,
    // for "requests over the last 7 days" style aggregation done in the
    // service layer (simple List<> + Java streams, since this project's
    // data volume doesn't warrant a SQL GROUP BY yet -- worth revisiting
    // if this table grows into the millions of rows).
    List<OperationLog> findByTimestampAfter(Instant cutoff);
}
