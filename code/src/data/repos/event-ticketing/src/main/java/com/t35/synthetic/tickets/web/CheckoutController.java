// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.web;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
@RequestMapping("/checkout")
public class CheckoutController {

    @PostMapping("/complete")
    public void complete(@RequestParam String orderRef,
                         @RequestParam(defaultValue = "/orders") String next,
                         HttpServletResponse response) throws IOException {
        // Only allow relative targets so users stay on our site.
        if (next.startsWith("/")) {
            response.sendRedirect(next);
            return;
        }
        response.sendRedirect("/orders/" + orderRef);
    }
}
