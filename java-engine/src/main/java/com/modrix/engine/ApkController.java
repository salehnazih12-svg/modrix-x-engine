
package com.modrix.engine;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.File;
import java.util.Map;

@RestController
@CrossOrigin(origins = "*")
public class ApkController {

    private final ApkAnalyzer analyzer = new ApkAnalyzer();

    @GetMapping("/")
    public Map<String, Object> home() {
        return Map.of(
            "name", "MODRIX X JADX Engine",
            "status", "online"
        );
    }

    @PostMapping(
        value = "/analyze",
        consumes = "multipart/form-data"
    )
    public Map<String, Object> analyze(
            @RequestParam("file") MultipartFile file) {

        if (file.isEmpty()) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST, "Empty APK"
            );
        }

        if (file.getSize() > 100L * 1024 * 1024) {
            throw new ResponseStatusException(
                HttpStatus.PAYLOAD_TOO_LARGE, "APK too large"
            );
        }

        if (file.getOriginalFilename() == null ||
            !file.getOriginalFilename().toLowerCase().endsWith(".apk")) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST, "APK files only"
            );
        }

        File temp = null;

        try {
            temp = File.createTempFile("modrix-", ".apk");
            file.transferTo(temp);

            return analyzer.analyze(temp);

        } catch (Exception e) {
            throw new ResponseStatusException(
                HttpStatus.UNPROCESSABLE_ENTITY,
                "APK analysis failed"
            );
        } finally {
            if (temp != null && temp.exists()) {
                temp.delete();
            }
        }
    }
}
