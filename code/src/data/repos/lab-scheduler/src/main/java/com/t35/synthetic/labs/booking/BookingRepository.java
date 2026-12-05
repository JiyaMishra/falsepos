// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.booking;

import com.t35.synthetic.labs.model.Booking;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class BookingRepository {

    private final JdbcTemplate jdbc;

    public BookingRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Booking> findAllForRoom(String roomCode) {
        return jdbc.query("SELECT id, room_code, booked_by, starts_at, status FROM bookings WHERE room_code = ?",
                (rs, n) -> new Booking(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
                        rs.getString(5)),
                roomCode);
    }
}
