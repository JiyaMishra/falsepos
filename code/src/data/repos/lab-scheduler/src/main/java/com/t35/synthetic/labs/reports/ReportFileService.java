// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.reports;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class ReportFileService {

    private final String reportsDir;

    public ReportFileService(@Value("${labs.reports.dir}") String reportsDir) {
        this.reportsDir = reportsDir;
    }

    public byte[] load(String name) {
        String cleaned = name.replace("../", "");
        Path file = Paths.get(reportsDir, cleaned);
        try {
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
