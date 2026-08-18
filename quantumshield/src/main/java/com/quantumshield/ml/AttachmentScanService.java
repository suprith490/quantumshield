package com.quantumshield.ml;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.springframework.stereotype.Service;

/**
 * Module 6, third piece: suspicious attachment detection. Two layers --
 * cheap filename checks first, then an actual look at the file's binary
 * header ("magic bytes") to catch a mismatch the filename alone would
 * miss, e.g. a file called "invoice.pdf" that is actually an .exe
 * underneath. Magic-byte sniffing is a standard, real technique (it's
 * how the Unix `file` command and antivirus engines make their first
 * pass) -- not something invented for this project.
 */
@Service
public class AttachmentScanService {

    private static final Set<String> DANGEROUS_EXTENSIONS = Set.of(
            "exe", "bat", "cmd", "com", "scr", "pif", "vbs", "vbe", "js", "jse",
            "wsf", "wsh", "msi", "msp", "ps1", "jar", "reg", "hta", "cpl", "lnk");

    private static final Set<String> MACRO_ENABLED_OFFICE_EXTENSIONS = Set.of(
            "docm", "xlsm", "pptm", "dotm", "xltm");

    private static final Set<String> ARCHIVE_EXTENSIONS = Set.of("zip", "rar", "7z", "iso");

    // Right-to-left override -- a classic trick to disguise a real
    // extension, e.g. "gnp.exe" rendered with RTLO displays as "exe.png".
    private static final char RTLO_CHAR = '\u202E';

    public AttachmentScanResult scan(String originalFilename, long sizeBytes, byte[] headerBytes) {

        List<String> indicators = new ArrayList<>();
        int score = 0;

        String fileName = originalFilename == null ? "unknown" : originalFilename;
        String lower = fileName.toLowerCase(Locale.ROOT);
        String extension = extractExtension(lower);

        if (fileName.indexOf(RTLO_CHAR) >= 0) {
            indicators.add("Filename contains a right-to-left override character — used to visually disguise the real extension (+35)");
            score += 35;
        }

        if (DANGEROUS_EXTENSIONS.contains(extension)) {
            indicators.add("Extension \"." + extension + "\" is directly executable/script content (+30)");
            score += 30;
        }

        if (MACRO_ENABLED_OFFICE_EXTENSIONS.contains(extension)) {
            indicators.add("Macro-enabled Office document (\"." + extension + "\") — can run embedded code on open (+15)");
            score += 15;
        }

        if (isDoubleExtension(lower)) {
            indicators.add("Double extension detected (e.g. \"name.pdf.exe\") — classic disguise technique (+25)");
            score += 25;
        }

        if (fileName.length() > 100) {
            indicators.add("Unusually long filename (" + fileName.length() + " characters) — can be used to push the real extension out of view (+10)");
            score += 10;
        }

        if (ARCHIVE_EXTENSIONS.contains(extension)) {
            indicators.add("Archive file — contents were not inspected; treat as unverified until extracted and scanned individually (+5)");
            score += 5;
        }

        String detectedType = sniffMagicBytes(headerBytes);
        if (detectedType != null) {
            boolean mismatch = switch (detectedType) {
                case "PE_EXECUTABLE" -> !DANGEROUS_EXTENSIONS.contains(extension) && !"dll".equals(extension);
                case "PDF" -> !"pdf".equals(extension);
                case "ZIP_OR_OFFICE" -> !ARCHIVE_EXTENSIONS.contains(extension)
                        && !Set.of("docx", "xlsx", "pptx", "docm", "xlsm", "pptm").contains(extension);
                case "PNG" -> !"png".equals(extension);
                case "JPEG" -> !Set.of("jpg", "jpeg").contains(extension);
                default -> false;
            };

            if (mismatch) {
                indicators.add("Content does not match the file extension: header looks like " + detectedType
                        + " but the name claims \"." + extension + "\" (+40)");
                score += 40;
            }
        }

        int finalScore = Math.min(score, 100);
        String verdict;
        if (finalScore >= 60) {
            verdict = "DANGEROUS";
        } else if (finalScore >= 25) {
            verdict = "SUSPICIOUS";
        } else {
            verdict = "SAFE";
            if (indicators.isEmpty()) {
                indicators.add("No known risk indicators found");
            }
        }

        return new AttachmentScanResult(fileName, sizeBytes, finalScore, verdict, indicators);
    }

    private String extractExtension(String lowerFileName) {
        int lastDot = lowerFileName.lastIndexOf('.');
        if (lastDot < 0 || lastDot == lowerFileName.length() - 1) return "";
        return lowerFileName.substring(lastDot + 1);
    }

    // "invoice.pdf.exe" -> the SECOND-to-last segment looks like a real,
    // common document/media extension, but it's not the actual (last)
    // extension. That combination is the tell -- a file genuinely named
    // "my.report.docx" doesn't trip this because "report" isn't a known
    // extension itself.
    private boolean isDoubleExtension(String lowerFileName) {
        String[] parts = lowerFileName.split("\\.");
        if (parts.length < 3) return false;
        String secondToLast = parts[parts.length - 2];
        Set<String> commonRealExtensions = Set.of(
                "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt", "csv");
        return commonRealExtensions.contains(secondToLast);
    }

    // Reads just the first few bytes -- file format "magic numbers" --
    // to identify real file type regardless of what the name claims.
    private String sniffMagicBytes(byte[] header) {
        if (header == null || header.length < 4) return null;

        if (header[0] == 'M' && header[1] == 'Z') {
            return "PE_EXECUTABLE"; // Windows .exe/.dll header
        }
        if (header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F') {
            return "PDF";
        }
        if ((header[0] & 0xFF) == 0x50 && (header[1] & 0xFF) == 0x4B) {
            return "ZIP_OR_OFFICE"; // .zip, and modern Office formats (they ARE zips)
        }
        if ((header[0] & 0xFF) == 0x89 && header[1] == 'P' && header[2] == 'N' && header[3] == 'G') {
            return "PNG";
        }
        if ((header[0] & 0xFF) == 0xFF && (header[1] & 0xFF) == 0xD8 && (header[2] & 0xFF) == 0xFF) {
            return "JPEG";
        }
        return null;
    }

    public record AttachmentScanResult(
            String fileName, long fileSizeBytes, int riskScore, String verdict, List<String> indicators) {}
}
