// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.transfer;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Component;

@Component
public class TicketOwnershipPolicy {

    private final TicketTransferRepository repository;

    public TicketOwnershipPolicy(TicketTransferRepository repository) {
        this.repository = repository;
    }

    public void requireOwner(long ticketId, String userId) {
        String owner = repository.ownerOf(ticketId);
        if (owner == null || !owner.equals(userId)) {
            throw new AccessDeniedException("only the ticket owner can transfer it");
        }
    }
}
