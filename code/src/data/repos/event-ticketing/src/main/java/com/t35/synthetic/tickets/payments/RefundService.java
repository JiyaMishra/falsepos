// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.payments;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class RefundService {

    private static final Logger log = LoggerFactory.getLogger(RefundService.class);

    public void refund(RefundRequest request) {
        log.info("Refund of {} cents for order {} to card {}",
                request.amountCents(), request.orderRef(), request.cardNumber());
        // gateway call omitted in this snapshot
    }
}
