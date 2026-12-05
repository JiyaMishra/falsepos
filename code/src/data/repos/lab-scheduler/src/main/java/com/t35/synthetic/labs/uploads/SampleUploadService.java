// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.uploads;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/** Stores microscope images. Files are served back only through the download API, never statically. */
@Service
public class SampleUploadService {

    private static final byte[] PNG_MAGIC = {(byte) 0x89, 'P', 'N', 'G'};
    private static final byte[] TIFF_MAGIC = {'I', 'I', 42, 0};
    private static final long MAX_BYTES = 20L * 1024 * 1024;

    private final Path storageDir;

    public SampleUploadService(@Value("${labs.uploads.dir}") String storageDir) {
        this.storageDir = Paths.get(storageDir).toAbsolutePath().normalize();
    }

    public String store(byte[] content) throws IOException {
        if (content.length == 0 || content.length > MAX_BYTES) {
            throw new IllegalArgumentException("image size out of range");
        }
        String extension = detectExtension(content);
        String storedName = UUID.randomUUID() + extension;
        Files.write(storageDir.resolve(storedName), content);
        return storedName;
    }

    private String detectExtension(byte[] content) {
        if (startsWith(content, PNG_MAGIC)) {
            return ".png";
        }
        if (startsWith(content, TIFF_MAGIC)) {
            return ".tiff";
        }
        throw new IllegalArgumentException("only PNG and TIFF images are accepted");
    }

    private static boolean startsWith(byte[] content, byte[] magic) {
        return content.length >= magic.length && Arrays.equals(Arrays.copyOf(content, magic.length), magic);
    }
}
