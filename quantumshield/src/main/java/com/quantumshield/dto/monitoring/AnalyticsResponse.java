package com.quantumshield.dto.monitoring;

import java.util.List;
import java.util.Map;

// Shaped deliberately as ready-to-chart data: operationsByAlgorithm and
// requestsByDay are exactly what a frontend bar/line chart component
// wants (label -> value pairs), so whoever builds the Research Dashboard
// screen (Module 11) doesn't have to reshape anything -- just bind this
// response straight to a chart.
public class AnalyticsResponse {

    private long totalOperations;
    private double successRatePercent;
    private Map<String, Long> operationsByAlgorithm;
    private List<DailyCount> requestsByDay;

    public AnalyticsResponse() {}

    public AnalyticsResponse(long totalOperations, double successRatePercent,
                              Map<String, Long> operationsByAlgorithm, List<DailyCount> requestsByDay) {
        this.totalOperations = totalOperations;
        this.successRatePercent = successRatePercent;
        this.operationsByAlgorithm = operationsByAlgorithm;
        this.requestsByDay = requestsByDay;
    }

    public long getTotalOperations() { return totalOperations; }
    public void setTotalOperations(long totalOperations) { this.totalOperations = totalOperations; }
    public double getSuccessRatePercent() { return successRatePercent; }
    public void setSuccessRatePercent(double successRatePercent) { this.successRatePercent = successRatePercent; }
    public Map<String, Long> getOperationsByAlgorithm() { return operationsByAlgorithm; }
    public void setOperationsByAlgorithm(Map<String, Long> operationsByAlgorithm) { this.operationsByAlgorithm = operationsByAlgorithm; }
    public List<DailyCount> getRequestsByDay() { return requestsByDay; }
    public void setRequestsByDay(List<DailyCount> requestsByDay) { this.requestsByDay = requestsByDay; }

    public record DailyCount(String date, long count) {}
}
