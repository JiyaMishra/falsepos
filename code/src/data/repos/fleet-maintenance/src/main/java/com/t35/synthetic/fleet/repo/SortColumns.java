// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.repo;

import java.util.Locale;
import java.util.Map;

/** Maps the public sort keys to fixed column names. Unknown keys fall back to the default. */
public final class SortColumns {

    private static final String DEFAULT_COLUMN = "opened_at";
    private static final Map<String, String> ALLOWED = Map.of(
            "opened", "opened_at",
            "due", "due_date",
            "priority", "priority_rank");

    private SortColumns() {
    }

    public static String resolve(String requested) {
        if (requested == null) {
            return DEFAULT_COLUMN;
        }
        return ALLOWED.getOrDefault(requested.toLowerCase(Locale.ROOT), DEFAULT_COLUMN);
    }
}
