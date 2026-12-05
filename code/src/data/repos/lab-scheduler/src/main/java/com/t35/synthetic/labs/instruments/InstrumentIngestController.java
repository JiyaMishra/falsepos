// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.instruments;

import com.t35.synthetic.labs.model.Reading;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/instruments")
public class InstrumentIngestController {

    private final JdbcTemplate jdbc;

    public InstrumentIngestController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostMapping("/{instrumentId}/readings")
    public ResponseEntity<Void> ingest(@PathVariable String instrumentId, @RequestBody List<Reading> readings) {
        for (Reading r : readings) {
            jdbc.update("INSERT INTO readings (instrument_id, metric, value, recorded_at) VALUES (?, ?, ?, ?)",
                    instrumentId, r.metric(), r.value(), r.recordedAtEpochMs());
        }
        return ResponseEntity.accepted().build();
    }
}
