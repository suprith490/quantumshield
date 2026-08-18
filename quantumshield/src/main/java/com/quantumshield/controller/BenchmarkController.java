package com.quantumshield.controller;

import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import com.quantumshield.benchmark.BenchmarkService;
import com.quantumshield.benchmark.BenchmarkReportService;
import com.quantumshield.benchmark.SecurityScoreService;
import com.quantumshield.dto.benchmark.BenchmarkResultResponse;
import com.quantumshield.dto.benchmark.BenchmarkRunRequest;
import com.quantumshield.entity.BenchmarkResult;
import com.quantumshield.exception.CryptoException;
import com.quantumshield.repository.BenchmarkResultRepository;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/research/benchmark")
public class BenchmarkController {

    private final BenchmarkService benchmarkService;
    private final BenchmarkResultRepository benchmarkResultRepository;
    private final BenchmarkReportService benchmarkReportService;
    private final SecurityScoreService securityScoreService;

    public BenchmarkController(BenchmarkService benchmarkService,
                                BenchmarkResultRepository benchmarkResultRepository,
                                BenchmarkReportService benchmarkReportService,
                                SecurityScoreService securityScoreService) {
        this.benchmarkService = benchmarkService;
        this.benchmarkResultRepository = benchmarkResultRepository;
        this.benchmarkReportService = benchmarkReportService;
        this.securityScoreService = securityScoreService;
    }

    // Runs the benchmark SYNCHRONOUSLY and returns the result immediately.
    // For iterations near the 1000 cap on RSA/ML-KEM (whose key generation
    // and operations are inherently slower than AES) this request can take
    // a few seconds — that's expected, not a bug.
    @PostMapping("/run")
    public BenchmarkResultResponse run(@Valid @RequestBody BenchmarkRunRequest request,
                                        Authentication authentication) {

        BenchmarkResult result = benchmarkService.runBenchmark(
                request.getAlgorithm(), request.getIterations(), authentication.getName());

        return toResponse(result);
    }

    @GetMapping("/results")
    public List<BenchmarkResultResponse> results(
            @RequestParam(required = false) String algorithm) {

        List<BenchmarkResult> results = (algorithm == null || algorithm.isBlank())
                ? benchmarkResultRepository.findAllByOrderByTimestampDesc()
                : benchmarkResultRepository.findByAlgorithmOrderByTimestampDesc(algorithm.toUpperCase());

        return results.stream().map(this::toResponse).toList();
    }

    // Aggregates ALL stored runs per algorithm into one summary row each —
    // exactly the shape a frontend bar/radar chart wants: one data point
    // per algorithm, not one per historical run.
    @GetMapping("/compare")
    public List<Map<String, Object>> compare() {
        return buildComparisonRows();
    }

    private List<Map<String, Object>> buildComparisonRows() {
        List<BenchmarkResult> all = benchmarkResultRepository.findAll();

        Map<String, List<BenchmarkResult>> byAlgorithm = all.stream()
                .collect(Collectors.groupingBy(BenchmarkResult::getAlgorithm));

        return byAlgorithm.entrySet().stream()
                .map(entry -> {
                    String algo = entry.getKey();
                    List<BenchmarkResult> runs = entry.getValue();

                    double avgTime = runs.stream().mapToDouble(BenchmarkResult::getAvgTimeMs).average().orElse(0);
                    double avgKeyGenTime = runs.stream().mapToDouble(BenchmarkResult::getKeyGenerationTimeMs).average().orElse(0);
                    double avgOutputSize = runs.stream().mapToInt(BenchmarkResult::getOutputSizeBytes).average().orElse(0);
                    int keySizeBits = runs.get(0).getKeySizeBits(); // constant per algorithm

                    return Map.<String, Object>of(
                            "algorithm", algo,
                            "runsIncluded", runs.size(),
                            "avgTimeMs", Math.round(avgTime * 1000.0) / 1000.0,
                            "avgKeyGenerationTimeMs", Math.round(avgKeyGenTime * 1000.0) / 1000.0,
                            "keySizeBits", keySizeBits,
                            "avgOutputSizeBytes", Math.round(avgOutputSize)
                    );
                })
                .sorted(Comparator.comparing(m -> (String) m.get("algorithm")))
                .toList();
    }

    // Plain CSV, no external library needed — small enough to build by
    // hand, and keeps this project dependency-light. A real export module
    // (Module 10 in full) would likely add Apache POI/OpenCSV for
    // Excel-native output, but CSV opens fine in Excel/Sheets as-is.
    @GetMapping("/export/csv")
    public ResponseEntity<byte[]> exportCsv() {
        List<BenchmarkResult> results = benchmarkResultRepository.findAllByOrderByTimestampDesc();

        StringWriter csv = new StringWriter();
        csv.write("algorithm,operation,iterations,avgTimeMs,minTimeMs,maxTimeMs,keyGenerationTimeMs,keySizeBits,outputSizeBytes,approxMemoryDeltaBytes,runByEmail,timestamp\n");

        for (BenchmarkResult r : results) {
            csv.write(String.join(",",
                    r.getAlgorithm(),
                    r.getOperation(),
                    String.valueOf(r.getIterations()),
                    String.valueOf(r.getAvgTimeMs()),
                    String.valueOf(r.getMinTimeMs()),
                    String.valueOf(r.getMaxTimeMs()),
                    String.valueOf(r.getKeyGenerationTimeMs()),
                    String.valueOf(r.getKeySizeBits()),
                    String.valueOf(r.getOutputSizeBytes()),
                    String.valueOf(r.getApproxMemoryDeltaBytes()),
                    r.getRunByEmail() == null ? "" : r.getRunByEmail(),
                    r.getTimestamp().toString()
            ));
            csv.write("\n");
        }

        byte[] bytes = csv.toString().getBytes(StandardCharsets.UTF_8);

        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("text/csv"))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=benchmark_results.csv")
                .body(bytes);
    }

    // PDF export -- the second half of Module 10's export requirement.
    // Built from the SAME aggregated rows as /compare, so the PDF table
    // and the JSON comparison endpoint can never silently disagree with
    // each other.
    @GetMapping("/export/pdf")
    public ResponseEntity<byte[]> exportPdf() {
        byte[] pdfBytes = benchmarkReportService.generatePdfReport(buildComparisonRows());

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=benchmark_report.pdf")
                .body(pdfBytes);
    }

    // Auto-generated chart -- Module 10's last requirement. ?metric=
    // selects which numeric field to plot; defaults to avgTimeMs.
    // Returns a real PNG image, viewable directly by pasting this URL
    // into a browser tab (with an Authorization header via an extension,
    // or just via Postman's Preview tab on the response).
    @GetMapping(value = "/chart", produces = MediaType.IMAGE_PNG_VALUE)
    public ResponseEntity<byte[]> chart(@RequestParam(defaultValue = "avgTimeMs") String metric) {

        Set<String> allowedMetrics = Set.of("avgTimeMs", "avgKeyGenerationTimeMs", "keySizeBits", "avgOutputSizeBytes");
        if (!allowedMetrics.contains(metric)) {
            throw new CryptoException("metric must be one of " + allowedMetrics);
        }

        String title = switch (metric) {
            case "avgTimeMs" -> "Average Operation Time (ms)";
            case "avgKeyGenerationTimeMs" -> "Average Key Generation Time (ms)";
            case "keySizeBits" -> "Key Size (bits)";
            default -> "Average Output Size (bytes)";
        };

        byte[] png = benchmarkReportService.generateBarChart(buildComparisonRows(), metric, title);

        return ResponseEntity.ok()
                .contentType(MediaType.IMAGE_PNG)
                .body(png);
    }

    // Security score reference table -- Module 11's last piece. See
    // SecurityScoreService's Javadoc for why this is a documented lookup
    // table rather than something derived from the timed benchmarks above.
    @GetMapping("/security-score")
    public List<SecurityScoreService.SecurityScore> securityScore() {
        return securityScoreService.getAll();
    }

    // Heat map data -- normalizes each metric to 0.0-1.0 per algorithm so
    // a frontend can color-code a grid consistently regardless of the
    // metric's actual unit (ms vs bits vs bytes all become comparable
    // "how high relative to the others" values). The raw numbers are
    // still included alongside the normalized ones so nothing is hidden
    // behind the 0-1 scaling.
    @GetMapping("/heatmap")
    public List<Map<String, Object>> heatmap() {
        List<Map<String, Object>> rows = buildComparisonRows();
        if (rows.isEmpty()) return rows;

        List<String> metrics = List.of("avgTimeMs", "avgKeyGenerationTimeMs", "keySizeBits", "avgOutputSizeBytes");
        Map<String, Double> maxByMetric = metrics.stream()
                .collect(Collectors.toMap(m -> m, m -> rows.stream()
                        .mapToDouble(r -> ((Number) r.get(m)).doubleValue())
                        .max().orElse(1)));

        return rows.stream().map(row -> {
            Map<String, Object> normalized = new java.util.LinkedHashMap<>();
            normalized.put("algorithm", row.get("algorithm"));
            for (String metric : metrics) {
                double raw = ((Number) row.get(metric)).doubleValue();
                double max = maxByMetric.get(metric);
                double normalizedValue = max == 0 ? 0 : raw / max;
                normalized.put(metric, raw);
                normalized.put(metric + "Normalized", Math.round(normalizedValue * 1000.0) / 1000.0);
            }
            return normalized;
        }).toList();
    }

    private BenchmarkResultResponse toResponse(BenchmarkResult r) {
        return new BenchmarkResultResponse(
                r.getAlgorithm(), r.getOperation(), r.getIterations(),
                r.getAvgTimeMs(), r.getMinTimeMs(), r.getMaxTimeMs(),
                r.getKeyGenerationTimeMs(), r.getKeySizeBits(), r.getOutputSizeBytes(),
                r.getApproxMemoryDeltaBytes(), r.getRunByEmail(), r.getTimestamp()
        );
    }
}
