// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.repo;

import com.t35.synthetic.fleet.model.WorkOrder;
import com.t35.synthetic.fleet.model.WorkOrderHeader;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class WorkOrderRepository {

    private static final RowMapper<WorkOrder> MAPPER = (rs, n) -> new WorkOrder(
            rs.getLong("id"), rs.getString("depot_code"), rs.getString("vin"),
            rs.getString("status"), rs.getString("resolution"));
    private static final RowMapper<WorkOrderHeader> HEADER_MAPPER =
            (rs, n) -> new WorkOrderHeader(rs.getLong("id"), rs.getString("depot_code"));

    private final JdbcTemplate jdbc;

    public WorkOrderRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<WorkOrderHeader> findHeader(long id) {
        return jdbc.query("SELECT id, depot_code FROM work_orders WHERE id = ?", HEADER_MAPPER, id)
                .stream().findFirst();
    }

    public Optional<WorkOrder> findById(long id) {
        return jdbc.query("SELECT * FROM work_orders WHERE id = ?", MAPPER, id)
                .stream().findFirst();
    }

    public int updateStatus(long id, String status, String resolution) {
        return jdbc.update("UPDATE work_orders SET status = ?, resolution = ? WHERE id = ?",
                status, resolution, id);
    }

    public List<WorkOrder> findByDepotOrdered(String depotCode, String orderColumn) {
        String sql = "SELECT * FROM work_orders WHERE depot_code = ? ORDER BY " + orderColumn + " DESC";
        return jdbc.query(sql, MAPPER, depotCode);
    }
}
