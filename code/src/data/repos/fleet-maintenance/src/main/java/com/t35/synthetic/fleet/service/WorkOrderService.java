// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.service;

import com.t35.synthetic.fleet.model.WorkOrder;
import com.t35.synthetic.fleet.model.WorkOrderHeader;
import com.t35.synthetic.fleet.repo.SortColumns;
import com.t35.synthetic.fleet.repo.WorkOrderRepository;
import com.t35.synthetic.fleet.security.WorkOrderAccessPolicy;
import java.util.List;
import java.util.NoSuchElementException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
public class WorkOrderService {

    private final WorkOrderRepository repository;
    private final WorkOrderAccessPolicy policy;

    public WorkOrderService(WorkOrderRepository repository, WorkOrderAccessPolicy policy) {
        this.repository = repository;
        this.policy = policy;
    }

    public WorkOrder get(long id, Authentication auth) {
        WorkOrderHeader header = repository.findHeader(id)
                .orElseThrow(() -> new NoSuchElementException("work order " + id + " not found"));
        policy.assertCanView(auth, header);
        return repository.findById(id).orElseThrow();
    }

    public WorkOrder close(long id, String resolution, Authentication auth) {
        WorkOrderHeader header = repository.findHeader(id)
                .orElseThrow(() -> new NoSuchElementException("work order " + id + " not found"));
        policy.assertCanEdit(auth, header);
        repository.updateStatus(id, "CLOSED", resolution);
        return repository.findById(id).orElseThrow();
    }

    public List<WorkOrder> listForDepot(String sort, Authentication auth) {
        String depot = policy.depotOf(auth);
        String column = SortColumns.resolve(sort);
        return repository.findByDepotOrdered(depot, column);
    }
}
