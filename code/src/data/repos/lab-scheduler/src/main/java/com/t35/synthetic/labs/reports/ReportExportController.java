// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.reports;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class ReportExportController {

    private final ReportFileService reportFiles;

    public ReportExportController(ReportFileService reportFiles) {
        this.reportFiles = reportFiles;
    }

    @GetMapping("/download")
    public ResponseEntity<byte[]> download(@RequestParam String name) {
        return ResponseEntity.ok(reportFiles.load(name));
    }
}
