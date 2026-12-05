// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.web;

import com.t35.synthetic.fleet.model.WorkOrder;
import com.t35.synthetic.fleet.service.WorkOrderService;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/work-orders")
public class WorkOrderController {

    private final WorkOrderService service;

    public WorkOrderController(WorkOrderService service) {
        this.service = service;
    }

    @GetMapping("/{id}")
    public WorkOrder get(@PathVariable long id, Authentication auth) {
        return service.get(id, auth);
    }

    @PostMapping("/{id}/close")
    public WorkOrder close(@PathVariable long id, @RequestParam String resolution, Authentication auth) {
        return service.close(id, resolution, auth);
    }

    @GetMapping
    public List<WorkOrder> list(@RequestParam(defaultValue = "opened") String sort, Authentication auth) {
        return service.listForDepot(sort, auth);
    }
}
