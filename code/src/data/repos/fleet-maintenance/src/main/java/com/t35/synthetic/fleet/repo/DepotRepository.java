// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.repo;

import com.t35.synthetic.fleet.model.DepotSummary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class DepotRepository {

    private final JdbcTemplate jdbc;

    public DepotRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public DepotSummary summarise(String depotCode) {
        Integer vehicles = jdbc.queryForObject(
                "SELECT COUNT(*) FROM vehicles WHERE depot_code = ?", Integer.class, depotCode);
        Integer open = jdbc.queryForObject(
                "SELECT COUNT(*) FROM work_orders WHERE depot_code = ? AND status = 'OPEN'", Integer.class, depotCode);
        return new DepotSummary(depotCode, vehicles == null ? 0 : vehicles, open == null ? 0 : open);
    }

    public int transferVehicle(long vehicleId, String toDepot) {
        return jdbc.update("UPDATE vehicles SET depot_code = ? WHERE id = ?", toDepot, vehicleId);
    }
}
