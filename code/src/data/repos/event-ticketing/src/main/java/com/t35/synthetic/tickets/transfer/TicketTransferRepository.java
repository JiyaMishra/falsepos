// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.transfer;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class TicketTransferRepository {

    private final JdbcTemplate jdbc;

    public TicketTransferRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public String ownerOf(long ticketId) {
        return jdbc.queryForObject("SELECT owner_id FROM tickets WHERE id = ?", String.class, ticketId);
    }

    public int reassignOwner(long ticketId, String newOwnerId) {
        return jdbc.update("UPDATE tickets SET owner_id = ?, transferred_at = CURRENT_TIMESTAMP WHERE id = ?",
                newOwnerId, ticketId);
    }
}
