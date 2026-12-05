// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.orders;

import com.t35.synthetic.tickets.model.Event;
import com.t35.synthetic.tickets.model.Organizer;
import com.t35.synthetic.tickets.model.Review;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Event, venue and organizer data is entered by organizers through the self-service portal. */
@Repository
public class EventCatalog {

    private final JdbcTemplate jdbc;

    public EventCatalog(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Event event(long id) {
        return jdbc.queryForObject("SELECT id, title, venue_name, starts_at FROM events WHERE id = ?",
                (rs, n) -> new Event(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4)), id);
    }

    public List<Review> reviews(long eventId) {
        return jdbc.query("SELECT author_name, headline, body, stars FROM reviews WHERE event_id = ?",
                (rs, n) -> new Review(rs.getString(1), rs.getString(2), rs.getString(3), rs.getInt(4)), eventId);
    }

    public Organizer organizer(long id) {
        return jdbc.queryForObject("SELECT id, display_name, bio_html FROM organizers WHERE id = ?",
                (rs, n) -> new Organizer(rs.getLong(1), rs.getString(2), rs.getString(3)), id);
    }
}
