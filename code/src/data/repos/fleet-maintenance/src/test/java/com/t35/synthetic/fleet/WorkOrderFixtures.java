// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet;

import org.springframework.jdbc.core.JdbcTemplate;

/** Seeds the in-memory test database. Used only by integration tests. */
public final class WorkOrderFixtures {

    static final String TEST_DB_PASSWORD = "fixture-only-pass";

    private WorkOrderFixtures() {
    }

    public static void seed(JdbcTemplate jdbc, String depot, String vin) {
        jdbc.execute("INSERT INTO work_orders (depot_code, vin, status) VALUES ('"
                + depot + "', '" + vin + "', 'OPEN')");
    }
}
