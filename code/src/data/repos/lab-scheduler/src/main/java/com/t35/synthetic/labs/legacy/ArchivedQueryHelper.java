// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.labs.legacy;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;

/** Pre-2025 reporting helper. Superseded by the warehouse exports; nothing calls it any more. */
public class ArchivedQueryHelper {

    private final JdbcTemplate jdbc;

    public ArchivedQueryHelper(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Map<String, Object>> usageByDepartment(String department, String year) {
        return jdbc.queryForList("SELECT room_code, COUNT(*) AS uses FROM bookings_archive WHERE department = '"
                + department + "' AND year = " + year + " GROUP BY room_code");
    }
}
