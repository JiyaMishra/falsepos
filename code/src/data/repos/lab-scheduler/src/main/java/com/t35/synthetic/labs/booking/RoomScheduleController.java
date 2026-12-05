// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.booking;

import com.t35.synthetic.labs.model.Booking;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/rooms")
public class RoomScheduleController {

    private final RoomScheduleService schedules;

    public RoomScheduleController(RoomScheduleService schedules) {
        this.schedules = schedules;
    }

    @GetMapping("/{roomCode}/bookings")
    public List<Booking> bookings(@PathVariable String roomCode, Authentication auth) {
        return schedules.scheduleFor(roomCode, auth);
    }
}
