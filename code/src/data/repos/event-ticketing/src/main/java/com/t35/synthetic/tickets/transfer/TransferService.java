// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.transfer;

import org.springframework.stereotype.Service;

@Service
public class TransferService {

    private final TicketTransferRepository repository;
    private final TicketOwnershipPolicy ownershipPolicy;

    public TransferService(TicketTransferRepository repository, TicketOwnershipPolicy ownershipPolicy) {
        this.repository = repository;
        this.ownershipPolicy = ownershipPolicy;
    }

    public void transfer(long ticketId, String currentUserId, String recipientId) {
        ownershipPolicy.requireOwner(ticketId, currentUserId);
        repository.reassignOwner(ticketId, recipientId);
    }
}
