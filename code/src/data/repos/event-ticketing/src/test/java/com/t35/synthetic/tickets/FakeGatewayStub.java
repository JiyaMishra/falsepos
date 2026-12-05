// team-created synthetic (T35): fictional code for testing ProofPath. Not from any real system.
package com.t35.synthetic.tickets;

import com.github.tomakehurst.wiremock.WireMockServer;

/** Local fake of the payment gateway for integration tests. */
public class FakeGatewayStub {

    static final String FAKE_GATEWAY_SECRET = "sk_test_synthetic_000000";

    private final WireMockServer server = new WireMockServer(0);

    public void start() {
        server.start();
    }

    public String secret() {
        return FAKE_GATEWAY_SECRET;
    }
}
