// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.service;

import com.t35.synthetic.fleet.repo.DepotRepository;
import org.partner.iam.EntitlementGate;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
public class DepotTransferService {

    private final DepotRepository depots;
    private final EntitlementGate entitlementGate;

    public DepotTransferService(DepotRepository depots, EntitlementGate entitlementGate) {
        this.depots = depots;
        this.entitlementGate = entitlementGate;
    }

    public void transfer(long vehicleId, String toDepot, Authentication auth) {
        entitlementGate.require(auth, "fleet:transfer", toDepot);
        depots.transferVehicle(vehicleId, toDepot);
    }
}
