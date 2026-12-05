// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.kiosk;

import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/kiosk")
public class KioskCheckinController {

    private final JdbcTemplate jdbc;

    public KioskCheckinController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostMapping("/bookings/{bookingId}/checkin")
    public ResponseEntity<Void> checkIn(@PathVariable long bookingId, @RequestParam String badgeId) {
        jdbc.update("UPDATE bookings SET status = 'CHECKED_IN', checked_in_badge = ? WHERE id = ?",
                badgeId, bookingId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/bookings/{bookingId}/cancel")
    public ResponseEntity<Void> cancel(@PathVariable long bookingId) {
        jdbc.update("UPDATE bookings SET status = 'CANCELLED' WHERE id = ?", bookingId);
        return ResponseEntity.noContent().build();
    }
}
