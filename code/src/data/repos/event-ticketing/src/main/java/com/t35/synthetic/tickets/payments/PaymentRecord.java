// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets.payments;

public record PaymentRecord(String orderRef, String cardNumber, String cardholderEmail, long amountCents) {

    @Override
    public String toString() {
        String last4 = cardNumber == null || cardNumber.length() < 4
                ? "****" : cardNumber.substring(cardNumber.length() - 4);
        return "PaymentRecord[orderRef=" + orderRef + ", card=****" + last4
                + ", email=<redacted>, amountCents=" + amountCents + "]";
    }
}
