// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.booking;

import com.t35.synthetic.labs.model.Booking;
import edu.campus.sso.RoomAccessClient;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
public class RoomScheduleService {

    private final BookingRepository bookings;
    private final RoomAccessClient roomAccess;

    public RoomScheduleService(BookingRepository bookings, RoomAccessClient roomAccess) {
        this.bookings = bookings;
        this.roomAccess = roomAccess;
    }

    public List<Booking> scheduleFor(String roomCode, Authentication auth) {
        roomAccess.checkCanViewSchedule(auth.getName(), roomCode);
        return bookings.findAllForRoom(roomCode);
    }
}
