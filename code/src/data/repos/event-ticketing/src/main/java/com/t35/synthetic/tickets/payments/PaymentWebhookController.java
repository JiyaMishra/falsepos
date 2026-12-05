// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.payments;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/payments")
public class PaymentWebhookController {

    private final WebhookSigner signer;
    private final PaymentAuditLogger auditLogger;
    private final RefundService refundService;

    public PaymentWebhookController(WebhookSigner signer, PaymentAuditLogger auditLogger,
                                    RefundService refundService) {
        this.signer = signer;
        this.auditLogger = auditLogger;
        this.refundService = refundService;
    }

    @PostMapping("/captured")
    public ResponseEntity<Void> captured(@RequestBody PaymentRecord record,
                                         @RequestHeader("X-Signature") String signature) {
        if (!signer.verify(record.orderRef() + ":" + record.amountCents(), signature)) {
            return ResponseEntity.status(401).build();
        }
        auditLogger.captured(record);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/refunds")
    public ResponseEntity<Void> refund(@RequestBody RefundRequest request) {
        refundService.refund(request);
        return ResponseEntity.accepted().build();
    }
}
