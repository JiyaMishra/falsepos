// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.web;

import com.t35.synthetic.tickets.model.Ticket;
import com.t35.synthetic.tickets.orders.TicketLookupRepository;
import java.security.Principal;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final TicketLookupRepository tickets;

    public OrderController(TicketLookupRepository tickets) {
        this.tickets = tickets;
    }

    @GetMapping("/{orderRef}/tickets")
    public List<Ticket> tickets(@PathVariable String orderRef, Principal principal) {
        return tickets.findByOrder(orderRef, principal.getName());
    }
}
