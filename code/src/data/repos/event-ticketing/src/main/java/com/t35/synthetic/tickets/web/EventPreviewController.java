// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.web;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/preview")
public class EventPreviewController {

    private final JdbcTemplate jdbc;

    public EventPreviewController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostMapping("/events/{id}/publish")
    public int publishDraft(@PathVariable long id) {
        return jdbc.update("UPDATE events SET status = 'PUBLISHED' WHERE id = ? AND status = 'DRAFT'", id);
    }
}
