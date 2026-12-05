// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.legacy;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

/** Replaced by the telematics fuel feed in 2024. Kept for reference only. */
public class LegacyFuelImport {

    private final Connection connection;

    public LegacyFuelImport(Connection connection) {
        this.connection = connection;
    }

    public int importRow(String vin, String litres, String station) throws SQLException {
        try (Statement st = connection.createStatement()) {
            return st.executeUpdate("INSERT INTO fuel_log (vin, litres, station) VALUES ('"
                    + vin + "', " + litres + ", '" + station + "')");
        }
    }
}
