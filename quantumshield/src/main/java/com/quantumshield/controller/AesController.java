package com.quantumshield.controller;

import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import com.quantumshield.crypto.AesService;
import com.quantumshield.dto.crypto.AesDecryptRequest;
import com.quantumshield.dto.crypto.AesDecryptResponse;
import com.quantumshield.dto.crypto.AesEncryptRequest;
import com.quantumshield.dto.crypto.AesEncryptResponse;
import com.quantumshield.dto.crypto.AesKeyResponse;
import com.quantumshield.exception.CryptoException;

import jakarta.validation.Valid;

// No @PreAuthorize here: every endpoint under /crypto/** is already covered
// by the .anyRequest().authenticated() rule in SecurityConfig — any logged
// in user (STUDENT, RESEARCHER, or ADMIN) can use it. Tighten this later
// with role checks if you want crypto operations restricted further.
@RestController
@RequestMapping("/crypto/aes")
public class AesController {

    private final AesService aesService;

    public AesController(AesService aesService) {
        this.aesService = aesService;
    }

    @GetMapping("/generate-key")
    public AesKeyResponse generateKey() {
        return new AesKeyResponse(aesService.generateKey());
    }

    @PostMapping("/encrypt")
    public AesEncryptResponse encrypt(@Valid @RequestBody AesEncryptRequest request) {

        // If the caller didn't supply a key, generate one server-side and
        // hand it back in the response — convenient for quick testing, but
        // in a real deployment the key should be generated and stored by
        // the client/key-management layer, not routinely returned by the
        // encrypt endpoint itself.
        String key = (request.getKey() == null || request.getKey().isBlank())
                ? aesService.generateKey()
                : request.getKey();

        AesService.EncryptionResult result = aesService.encrypt(request.getPlainText(), key);

        return new AesEncryptResponse(
                result.cipherTextBase64(),
                result.ivBase64(),
                key
        );
    }

    @PostMapping("/decrypt")
    public AesDecryptResponse decrypt(@Valid @RequestBody AesDecryptRequest request) {

        String plainText = aesService.decrypt(
                request.getCipherText(),
                request.getIv(),
                request.getKey());

        return new AesDecryptResponse(plainText);
    }

    // Multipart file in, encrypted bytes out as a downloadable .enc file.
    // The AES key used is returned in a response header (X-Aes-Key) since
    // it can't be mixed into the binary body without corrupting the file
    // format for the client trying to save it.
    @PostMapping(value = "/encrypt-file", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<byte[]> encryptFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "key", required = false) String key) {

        String aesKey = (key == null || key.isBlank()) ? aesService.generateKey() : key;

        byte[] plainBytes = readBytes(file);
        byte[] encryptedBytes = aesService.encryptFile(plainBytes, aesKey);

        String downloadName = file.getOriginalFilename() == null
                ? "encrypted.enc"
                : file.getOriginalFilename() + ".enc";

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header("X-Aes-Key", aesKey)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(downloadName).build().toString())
                .body(encryptedBytes);
    }

    // Multipart .enc file in (as produced by encrypt-file above) + the AES
    // key that was used, decrypted bytes out as the original file.
    @PostMapping(value = "/decrypt-file", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<byte[]> decryptFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam("key") String key) {

        byte[] encryptedBytes = readBytes(file);
        byte[] plainBytes = aesService.decryptFile(encryptedBytes, key);

        String downloadName = file.getOriginalFilename() == null
                ? "decrypted"
                : file.getOriginalFilename().replaceAll("\\.enc$", "");

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(downloadName).build().toString())
                .body(plainBytes);
    }

    // Multiple files in ("a folder"), one encrypted archive out. We zip
    // all uploaded files together first (preserving their original names
    // as zip entries), then run the SAME encryptFile() used for a single
    // file on the zip's bytes — a folder, cryptographically, is nothing
    // more than "one big file" once it's zipped, so no new AES logic is
    // needed here, just packaging.
    @PostMapping(value = "/encrypt-folder", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<byte[]> encryptFolder(
            @RequestParam("files") MultipartFile[] files,
            @RequestParam(value = "key", required = false) String key) {

        String aesKey = (key == null || key.isBlank()) ? aesService.generateKey() : key;

        byte[] zippedBytes = zipFiles(files);
        byte[] encryptedBytes = aesService.encryptFile(zippedBytes, aesKey);

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header("X-Aes-Key", aesKey)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename("folder.zip.enc").build().toString())
                .body(encryptedBytes);
    }

    // Reverses encrypt-folder: decrypt back to the zip's raw bytes, hand
    // that zip back to the caller. We deliberately do NOT auto-extract it
    // server-side — writing attacker-controlled filenames straight to disk
    // is a classic "zip slip" path-traversal vulnerability. Handing back
    // the zip and letting the client extract it locally avoids that risk
    // entirely.
    @PostMapping(value = "/decrypt-folder", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<byte[]> decryptFolder(
            @RequestParam("file") MultipartFile file,
            @RequestParam("key") String key) {

        byte[] encryptedBytes = readBytes(file);
        byte[] zipBytes = aesService.decryptFile(encryptedBytes, key);

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename("folder.zip").build().toString())
                .body(zipBytes);
    }

    private byte[] zipFiles(MultipartFile[] files) {
        try (java.io.ByteArrayOutputStream byteStream = new java.io.ByteArrayOutputStream();
             java.util.zip.ZipOutputStream zipStream = new java.util.zip.ZipOutputStream(byteStream)) {

            for (MultipartFile file : files) {
                String entryName = file.getOriginalFilename() == null
                        ? "file-" + System.nanoTime()
                        : file.getOriginalFilename();

                zipStream.putNextEntry(new java.util.zip.ZipEntry(entryName));
                zipStream.write(file.getBytes());
                zipStream.closeEntry();
            }

            zipStream.finish();
            return byteStream.toByteArray();
        } catch (java.io.IOException e) {
            throw new CryptoException("Could not zip uploaded files: " + e.getMessage(), e);
        }
    }

    private byte[] readBytes(MultipartFile file) {
        try {
            return file.getBytes();
        } catch (java.io.IOException e) {
            throw new CryptoException("Could not read uploaded file: " + e.getMessage(), e);
        }
    }
}
