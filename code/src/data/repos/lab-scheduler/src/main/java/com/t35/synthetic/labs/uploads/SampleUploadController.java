// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.uploads;

import java.io.IOException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/samples")
public class SampleUploadController {

    private final SampleUploadService uploads;

    public SampleUploadController(SampleUploadService uploads) {
        this.uploads = uploads;
    }

    @PostMapping("/{bookingId}/images")
    public String upload(@RequestParam("file") MultipartFile file) throws IOException {
        return uploads.store(file.getBytes());
    }
}
