// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.transfer;

import java.security.Principal;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/tickets")
public class TransferController {

    private final TransferService transferService;
    private final SupportReassignService supportReassignService;

    public TransferController(TransferService transferService, SupportReassignService supportReassignService) {
        this.transferService = transferService;
        this.supportReassignService = supportReassignService;
    }

    @PostMapping("/{ticketId}/transfer")
    public ResponseEntity<Void> transfer(@PathVariable long ticketId, @RequestParam String recipientId,
                                         Principal principal) {
        transferService.transfer(ticketId, principal.getName(), recipientId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{ticketId}/support-reassign")
    public ResponseEntity<Void> supportReassign(@PathVariable long ticketId, @RequestParam String newOwnerId,
                                                Principal principal) {
        supportReassignService.reassign(ticketId, newOwnerId, principal.getName());
        return ResponseEntity.noContent().build();
    }
}
