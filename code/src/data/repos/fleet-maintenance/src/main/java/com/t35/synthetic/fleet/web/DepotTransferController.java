// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.web;

import com.t35.synthetic.fleet.service.DepotTransferService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/depots")
public class DepotTransferController {

    private final DepotTransferService transfers;

    public DepotTransferController(DepotTransferService transfers) {
        this.transfers = transfers;
    }

    @PostMapping("/transfers/{vehicleId}")
    public ResponseEntity<Void> transfer(@PathVariable long vehicleId, @RequestParam String toDepot,
                                         Authentication auth) {
        transfers.transfer(vehicleId, toDepot, auth);
        return ResponseEntity.accepted().build();
    }
}
