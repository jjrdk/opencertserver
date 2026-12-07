Feature: Registration authority host
    The RA host (opencertserver.ra.server) is a thin delegator. It forwards certificate
    operations to a backing certificate authority over a trusted HTTPS connection using the RA
    peer client (opencertserver.ra), which itself talks to the CA through opencertserver.ca.client.
    The RA never grants scope the CA has not delegated: out-of-scope requests are rejected by the
    backing CA and the RA surfaces the 400 to its caller.

    Scenario: The RA host enrolls an in-scope subject via the backing CA
        Given a certificate server
        And an outbound RA peer for "host.tenant-a.example.com"
        When the RA enrolls a certificate
        Then the RA receives a CA-issued certificate
        And the peer request uses HTTPS

    Scenario: An out-of-scope subject is rejected by the backing CA
        Given a certificate server
        And an outbound RA peer for "tenant-b.example.com"
        When the RA enrolls a certificate
        Then the central CA rejects the RA request

    Scenario: A renewal re-applies the CA policy
        Given a certificate server
        And an outbound RA peer for "host.tenant-a.example.com"
        When the RA enrolls a certificate
        And the RA renews the certificate
        Then the RA receives a CA-issued certificate
        And the peer request uses HTTPS

    Scenario: The RA host enforces HTTPS-only transport to the CA
        Given a certificate server
        And an outbound RA peer for "host.tenant-a.example.com"
        When the RA enrolls a certificate
        Then the peer request uses HTTPS

    Scenario: The RA HTTP endpoint delegates enrollment to the backing CA
        Given a certificate server
        And an outbound RA peer for "host.tenant-a.example.com"
        And a standalone RA host backed by the certificate server
        When the RA HTTP client submits the CSR to the enrollment endpoint
        Then the RA returns a certificate issued by the backing CA

    Scenario: The RA HTTP endpoint returns a backing CA rejection
        Given a certificate server
        And an outbound RA peer for "tenant-b.example.com"
        And a standalone RA host backed by the certificate server
        When the RA HTTP client submits the CSR to the enrollment endpoint
        Then the backing CA rejection is returned as HTTP 400

    # F1: the RA EST enrollment surface must be protected by a signature-verified JWT. A RA that
    # cannot verify the JWT signature must refuse to start rather than accept any well-formed token.
    Scenario: The RA refuses to start with a signature-unverified JWT
        Given a RA host with no JWT signing key
        When the RA host configures EST authentication
        Then the RA host fails to start

    Scenario: A JWT signed with a foreign key is rejected by the RA HTTP endpoint
        Given a certificate server
        And an outbound RA peer for "host.tenant-a.example.com"
        And a standalone RA host backed by the certificate server
        When the RA HTTP client submits a foreign-key JWT to EST enrollment
        Then the RA rejects the JWT at the HTTP endpoint

    Scenario: A JWT signed with the RA's key is accepted by the RA HTTP endpoint
        Given a certificate server
        And an outbound RA peer for "host.tenant-a.example.com"
        And a standalone RA host backed by the certificate server
        When the RA HTTP client submits an RA-key JWT to EST enrollment
        Then the RA accepts the JWT at the HTTP endpoint
