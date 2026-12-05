// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.admin;

import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Developer SQL console. Only registered when tickets.debug.sql-console=true. */
@RestController
@ConditionalOnProperty(name = "tickets.debug.sql-console", havingValue = "true")
@RequestMapping("/api/debug/sql")
public class SqlConsoleController {

    private final JdbcTemplate jdbc;

    public SqlConsoleController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostMapping
    public List<Map<String, Object>> run(@RequestBody String statement) {
        return jdbc.queryForList(statement);
    }
}
