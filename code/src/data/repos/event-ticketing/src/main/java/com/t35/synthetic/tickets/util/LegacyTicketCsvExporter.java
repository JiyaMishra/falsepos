// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

/** Old box-office export. The box office now uses the reporting service. */
public class LegacyTicketCsvExporter {

    private static final String EXPORT_ROOT = "/var/exports/box-office/";

    public Path export(String fileName, List<String> lines) throws IOException {
        Path target = Paths.get(EXPORT_ROOT + fileName);
        return Files.write(target, lines);
    }
}
