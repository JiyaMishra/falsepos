// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootTest
class BookingRepositoryIT {

    @Autowired
    JdbcTemplate jdbc;

    @Test
    void insertsBookingForRoom() {
        String room = "LAB-" + System.nanoTime();
        jdbc.execute("INSERT INTO bookings (room_code, booked_by, status) VALUES ('" + room + "', 'tester', 'OPEN')");
    }
}
