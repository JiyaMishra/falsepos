// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.transfer;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/** Lets the help desk move a ticket to another customer, e.g. after a duplicate account merge. */
@Service
public class SupportReassignService {

    private static final Logger log = LoggerFactory.getLogger(SupportReassignService.class);

    private final TicketTransferRepository repository;

    public SupportReassignService(TicketTransferRepository repository) {
        this.repository = repository;
    }

    public void reassign(long ticketId, String newOwnerId, String requestedBy) {
        log.info("Support reassign of ticket {} to {} requested by {}", ticketId, newOwnerId, requestedBy);
        repository.reassignOwner(ticketId, newOwnerId);
    }
}
