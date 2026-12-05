// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.web;

import com.t35.synthetic.fleet.model.Vehicle;
import com.t35.synthetic.fleet.repo.VehicleRepository;
import com.t35.synthetic.fleet.storage.ManualStore;
import java.util.List;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/vehicles")
public class VehicleController {

    private final VehicleRepository vehicles;
    private final ManualStore manuals;

    public VehicleController(VehicleRepository vehicles, ManualStore manuals) {
        this.vehicles = vehicles;
        this.manuals = manuals;
    }

    @GetMapping("/lookup")
    public List<Vehicle> lookup(@RequestParam String vin) {
        return vehicles.findByVinPrefix(vin);
    }

    @GetMapping("/manuals/{fileName}")
    public ResponseEntity<byte[]> manual(@PathVariable String fileName) {
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .body(manuals.read(fileName));
    }
}
