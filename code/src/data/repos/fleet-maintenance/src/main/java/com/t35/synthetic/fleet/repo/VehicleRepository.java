// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.repo;

import com.t35.synthetic.fleet.model.Vehicle;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class VehicleRepository {

    private static final RowMapper<Vehicle> MAPPER = (rs, n) -> new Vehicle(
            rs.getLong("id"), rs.getString("vin"), rs.getString("model"), rs.getString("depot_code"));

    private final JdbcTemplate jdbc;

    public VehicleRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Vehicle> findByVinPrefix(String vinPrefix) {
        String sql = "SELECT id, vin, model, depot_code FROM vehicles WHERE vin LIKE '" + vinPrefix + "%'";
        return jdbc.query(sql, MAPPER);
    }
}
