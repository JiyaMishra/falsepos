// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.web;

import com.t35.synthetic.fleet.model.DepotSummary;
import com.t35.synthetic.fleet.repo.DepotRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/depots")
public class AdminDepotController {

    private final DepotRepository depots;

    public AdminDepotController(DepotRepository depots) {
        this.depots = depots;
    }

    @GetMapping("/{depotCode}/summary")
    public DepotSummary summary(@PathVariable String depotCode) {
        return depots.summarise(depotCode);
    }
}
