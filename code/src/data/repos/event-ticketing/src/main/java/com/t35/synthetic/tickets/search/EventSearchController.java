// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.search;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/events/search")
public class EventSearchController {

    private final FilterExpressionParser parser;

    public EventSearchController(FilterExpressionParser parser) {
        this.parser = parser;
    }

    @GetMapping
    public String search(@RequestParam String filter) {
        return parser.parse(filter).describe();
    }
}
