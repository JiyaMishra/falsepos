// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.storage;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class ManualStore {

    private final Path baseDir;

    public ManualStore(@Value("${fleet.manuals.dir}") String baseDir) {
        this.baseDir = Paths.get(baseDir).toAbsolutePath().normalize();
    }

    public byte[] read(String fileName) {
        Path candidate = baseDir.resolve(fileName).normalize();
        if (!candidate.startsWith(baseDir)) {
            throw new IllegalArgumentException("manual is outside the manuals library");
        }
        try {
            return Files.readAllBytes(candidate);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
