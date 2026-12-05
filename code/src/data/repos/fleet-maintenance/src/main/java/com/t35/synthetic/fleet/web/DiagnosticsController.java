// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.fleet.web;

import java.util.Map;
import java.util.TreeMap;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Local troubleshooting only. */
@RestController
@Profile("dev")
@RequestMapping("/internal/diagnostics")
public class DiagnosticsController {

    @GetMapping("/environment")
    public Map<String, String> environment() {
        return new TreeMap<>(System.getenv());
    }
}
