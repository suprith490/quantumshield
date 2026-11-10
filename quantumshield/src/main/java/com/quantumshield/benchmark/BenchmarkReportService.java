package com.quantumshield.benchmark;

import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

import javax.imageio.ImageIO;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.springframework.stereotype.Service;

import com.quantumshield.exception.CryptoException;

/**
 * Module 10's last two pieces: PDF export and auto-generated charts.
 *
 * PDF (PDFBox): a plain, readable tabular report -- not a heavily
 * styled document. PDFBox's low-level content-stream API means every
 * line of text is manually positioned (no built-in "draw a table"
 * helper), which is why the layout below is a fixed set of x-coordinates
 * rather than something fancier. That's a deliberate, honest scope
 * choice: a production report tool would likely reach for a
 * higher-level library or a templating approach, but for a research
 * summary a plain table communicates the numbers just as well.
 *
 * Chart (java.awt.Graphics2D): rather than adding a whole charting
 * library (JFreeChart, etc.) for one bar chart, this draws directly onto
 * a BufferedImage using the JDK's own 2D graphics API and encodes it as
 * PNG. It's more code than calling a chart library would be, but it's
 * zero new dependencies for something this simple, and it's a fair
 * demonstration that you understand what a charting library is doing
 * underneath, rather than only knowing how to call one.
 */
@Service
public class BenchmarkReportService {

    private static final DateTimeFormatter TIMESTAMP_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    public byte[] generatePdfReport(List<Map<String, Object>> comparisonRows) {

        try (PDDocument document = new PDDocument()) {
            PDPage page = new PDPage(PDRectangle.A4);
            document.addPage(page);

            var titleFont = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
            var headerFont = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
            var bodyFont = new PDType1Font(Standard14Fonts.FontName.HELVETICA);

            float margin = 50;
            float y = page.getMediaBox().getHeight() - margin;
            float lineHeight = 16;

            try (PDPageContentStream content = new PDPageContentStream(document, page)) {

                content.beginText();
                content.setFont(titleFont, 16);
                content.newLineAtOffset(margin, y);
                content.showText("QuantumShield - Cryptographic Benchmark Report");
                content.endText();
                y -= lineHeight * 1.5;

                content.beginText();
                content.setFont(bodyFont, 9);
                content.newLineAtOffset(margin, y);
                content.showText("Generated: " + TIMESTAMP_FORMAT.format(Instant.now()));
                content.endText();
                y -= lineHeight * 1.5;

                float[] columnX = {margin, margin + 90, margin + 180, margin + 260, margin + 340, margin + 420};
                String[] headers = {"Algorithm", "Avg Time (ms)", "KeyGen (ms)", "Key Size (bits)", "Output (bytes)", "Runs"};

                content.setFont(headerFont, 9);
                content.beginText();
                content.newLineAtOffset(columnX[0], y);
                content.showText(headers[0]);
                content.endText();
                for (int i = 1; i < headers.length; i++) {
                    content.beginText();
                    content.newLineAtOffset(columnX[i], y);
                    content.showText(headers[i]);
                    content.endText();
                }
                y -= 4;
                content.setLineWidth(0.5f);
                content.moveTo(margin, y);
                content.lineTo(margin + 480, y);
                content.stroke();
                y -= lineHeight;

                content.setFont(bodyFont, 9);
                for (Map<String, Object> row : comparisonRows) {
                    if (y < margin) break; // single-page report; simplest honest bound for this scope

                    String[] values = {
                            String.valueOf(row.get("algorithm")),
                            String.valueOf(row.get("avgTimeMs")),
                            String.valueOf(row.get("avgKeyGenerationTimeMs")),
                            String.valueOf(row.get("keySizeBits")),
                            String.valueOf(row.get("avgOutputSizeBytes")),
                            String.valueOf(row.get("runsIncluded"))
                    };
                    for (int i = 0; i < values.length; i++) {
                        content.beginText();
                        content.newLineAtOffset(columnX[i], y);
                        content.showText(values[i]);
                        content.endText();
                    }
                    y -= lineHeight;
                }

                y -= lineHeight;
                content.setFont(bodyFont, 8);
                content.beginText();
                content.newLineAtOffset(margin, y);
                content.showText("Note: each algorithm is benchmarked on its own primary operation");
                content.endText();
                y -= lineHeight * 0.8f;
                content.beginText();
                content.setFont(bodyFont, 8);
                content.newLineAtOffset(margin, y);
                content.showText("(AES/RSA=encrypt, ML-KEM=encapsulate, ECC/ML-DSA=sign) -- see Avg Time caveat in docs.");
                content.endText();
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            document.save(out);
            return out.toByteArray();

        } catch (IOException e) {
            throw new CryptoException("PDF report generation failed: " + e.getMessage(), e);
        }
    }

    public byte[] generateBarChart(List<Map<String, Object>> comparisonRows, String metricKey, String chartTitle) {

        int width = 700;
        int height = 420;
        int marginLeft = 70;
        int marginBottom = 60;
        int marginTop = 50;
        int marginRight = 30;

        BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

        g.setColor(Color.WHITE);
        g.fillRect(0, 0, width, height);

        g.setColor(new Color(30, 30, 40));
        g.setFont(new Font("SansSerif", Font.BOLD, 16));
        g.drawString(chartTitle, marginLeft, 28);

        int plotWidth = width - marginLeft - marginRight;
        int plotHeight = height - marginTop - marginBottom;
        int baselineY = height - marginBottom;

        double maxValue = comparisonRows.stream()
                .mapToDouble(r -> toDouble(r.get(metricKey)))
                .max().orElse(1);
        if (maxValue <= 0) maxValue = 1;

        g.setColor(new Color(210, 210, 210));
        g.drawLine(marginLeft, marginTop, marginLeft, baselineY);
        g.drawLine(marginLeft, baselineY, marginLeft + plotWidth, baselineY);

        int barCount = comparisonRows.size();
        if (barCount == 0) {
            g.setFont(new Font("SansSerif", Font.PLAIN, 14));
            g.drawString("No benchmark data yet -- run some benchmarks first.", marginLeft, height / 2);
            return toPng(image);
        }

        int gap = 30;
        int barWidth = (plotWidth - gap * (barCount + 1)) / barCount;
        Color[] palette = {
                new Color(76, 211, 194), new Color(124, 156, 255), new Color(255, 176, 87),
                new Color(255, 107, 107), new Color(167, 139, 250)
        };

        g.setFont(new Font("SansSerif", Font.PLAIN, 12));
        int x = marginLeft + gap;
        for (int i = 0; i < barCount; i++) {
            Map<String, Object> row = comparisonRows.get(i);
            double value = toDouble(row.get(metricKey));
            int barHeight = (int) Math.round((value / maxValue) * (plotHeight - 20));

            g.setColor(palette[i % palette.length]);
            g.fillRoundRect(x, baselineY - barHeight, barWidth, barHeight, 6, 6);

            g.setColor(new Color(60, 60, 70));
            String valueLabel = trimTrailingZeros(value);
            int labelWidth = g.getFontMetrics().stringWidth(valueLabel);
            g.drawString(valueLabel, x + (barWidth - labelWidth) / 2, baselineY - barHeight - 6);

            String algoLabel = String.valueOf(row.get("algorithm"));
            int algoLabelWidth = g.getFontMetrics().stringWidth(algoLabel);
            g.drawString(algoLabel, x + (barWidth - algoLabelWidth) / 2, baselineY + 20);

            x += barWidth + gap;
        }

        g.dispose();
        return toPng(image);
    }

    private double toDouble(Object value) {
        if (value instanceof Number n) return n.doubleValue();
        try {
            return Double.parseDouble(String.valueOf(value));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private String trimTrailingZeros(double value) {
        if (value == Math.floor(value)) return String.valueOf((long) value);
        return String.valueOf(Math.round(value * 100.0) / 100.0);
    }

    private byte[] toPng(BufferedImage image) {
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            ImageIO.write(image, "png", out);
            return out.toByteArray();
        } catch (IOException e) {
            throw new CryptoException("Chart generation failed: " + e.getMessage(), e);
        }
    }
}
