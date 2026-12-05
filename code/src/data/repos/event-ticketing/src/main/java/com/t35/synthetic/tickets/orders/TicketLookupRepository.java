// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.orders;

import com.t35.synthetic.tickets.model.Ticket;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class TicketLookupRepository {

    private static final String BY_ORDER =
            "SELECT id, order_ref, owner_id, seat FROM tickets WHERE order_ref = ? AND owner_id = ?";

    private final JdbcTemplate jdbc;

    public TicketLookupRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Ticket> findByOrder(String orderRef, String ownerId) {
        return jdbc.query(BY_ORDER,
                (rs, n) -> new Ticket(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4)),
                orderRef, ownerId);
    }
}
