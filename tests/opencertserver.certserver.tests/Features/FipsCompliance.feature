@fips-compliance
Feature: FIPS-oriented CA profile enforcement
    When enabled, CA configuration loading rejects profiles that use cryptography below the configured policy.

    Scenario: FIPS enforcement accepts compliant RSA and ECDSA CA profiles
        Given FIPS enforcement is "enabled"
        And a CA profile set with compliant cryptographic material
        When the CA configuration is loaded
        Then FIPS enforcement accepts the profiles

    Scenario: FIPS enforcement rejects an undersized RSA key
        Given FIPS enforcement is "enabled"
        And a CA profile set with RSA-2048 cryptographic material
        When the CA configuration is loaded
        Then FIPS enforcement rejects the profiles because "minimum is RSA-3072"

    Scenario: FIPS enforcement rejects a SHA-1 CA certificate signature
        Given FIPS enforcement is "enabled"
        And a CA profile set with SHA-1 cryptographic material
        When the CA configuration is loaded
        Then FIPS enforcement rejects the profiles because "SHA-256-or-stronger"

    Scenario: FIPS enforcement rejects RSA-PSS with a weak mask hash
        Given FIPS enforcement is "enabled"
        And a CA profile set with RSA-PSS cryptographic material using a weak MGF hash
        When the CA configuration is loaded
        Then FIPS enforcement rejects the profiles because "SHA-256-or-stronger"

    Scenario: FIPS enforcement rejects RSA-PSS with omitted hash parameters
        Given FIPS enforcement is "enabled"
        And a CA profile set with RSA-PSS cryptographic material using default parameters
        When the CA configuration is loaded
        Then FIPS enforcement rejects the profiles because "SHA-256-or-stronger"

    Scenario: FIPS enforcement is opt-in
        Given FIPS enforcement is "disabled"
        And a CA profile set with RSA-2048 cryptographic material
        When the CA configuration is loaded
        Then FIPS enforcement accepts the profiles

    Scenario: FIPS enforcement rejects a non-compliant profile added during configuration reload
        Given FIPS enforcement is "enabled"
        And a CA profile set with compliant cryptographic material
        When the CA configuration is loaded
        Then FIPS enforcement accepts the profiles
        When a non-FIPS profile is added and the CA configuration is reloaded
        Then FIPS enforcement rejects the profiles because "minimum is RSA-3072"

    Scenario: FIPS enforcement rejects a non-compliant live CA rollover
        Given FIPS enforcement is "enabled"
        And a CA profile set with compliant cryptographic material
        When the CA configuration is loaded
        Then FIPS enforcement accepts the profiles
        When the active CA profile is rolled over to a non-FIPS certificate
        Then FIPS enforcement rejects the profiles because "minimum is RSA-3072"

    Scenario Outline: FIPS enforcement accepts pure post-quantum certificate algorithms
        Given FIPS enforcement is "enabled"
        And a CA profile with synthetic post-quantum public key and signature OID "<oid>" without parameters
        When the CA configuration is loaded
        Then FIPS enforcement accepts the profiles

        Examples:
          | oid                       |
          | 2.16.840.1.101.3.4.3.17  |
          | 2.16.840.1.101.3.4.3.18  |
          | 2.16.840.1.101.3.4.3.19  |
          | 2.16.840.1.101.3.4.3.20  |
          | 2.16.840.1.101.3.4.3.21  |
          | 2.16.840.1.101.3.4.3.22  |
          | 2.16.840.1.101.3.4.3.23  |
          | 2.16.840.1.101.3.4.3.24  |
          | 2.16.840.1.101.3.4.3.25  |
          | 2.16.840.1.101.3.4.3.26  |
          | 2.16.840.1.101.3.4.3.27  |
          | 2.16.840.1.101.3.4.3.28  |
          | 2.16.840.1.101.3.4.3.29  |
          | 2.16.840.1.101.3.4.3.30  |
          | 2.16.840.1.101.3.4.3.31  |

    Scenario Outline: FIPS enforcement accepts a native post-quantum CA profile
        Given FIPS enforcement is "enabled"
        And a native post-quantum CA profile using "<algorithm>"
        When the CA configuration is loaded
        Then FIPS enforcement accepts the profiles

        Examples:
          | algorithm             |
          | ML-DSA-44             |
          | ML-DSA-65             |
          | ML-DSA-87             |
          | SLH-DSA-SHA2-128s     |
          | SLH-DSA-SHA2-128f     |
          | SLH-DSA-SHA2-192s     |
          | SLH-DSA-SHA2-192f     |
          | SLH-DSA-SHA2-256s     |
          | SLH-DSA-SHA2-256f     |
          | SLH-DSA-SHAKE-128s    |
          | SLH-DSA-SHAKE-128f    |
          | SLH-DSA-SHAKE-192s    |
          | SLH-DSA-SHAKE-192f    |
          | SLH-DSA-SHAKE-256s    |
          | SLH-DSA-SHAKE-256f    |

    Scenario: FIPS enforcement protects a post-quantum CA rollover
        Given FIPS enforcement is "enabled"
        And a native post-quantum CA profile using "ML-DSA-44"
        When the CA configuration is loaded
        Then FIPS enforcement accepts the profiles
        When the post-quantum CA profile is rolled over to a non-FIPS certificate
        Then FIPS enforcement rejects the profiles because "minimum is RSA-3072"

    Scenario Outline: FIPS enforcement rejects post-quantum algorithm parameters
        Given FIPS enforcement is "enabled"
        And a CA profile with synthetic post-quantum <field> algorithm parameters
        When the CA configuration is loaded
        Then FIPS enforcement rejects the profiles because "<reason>"

        Examples:
          | field      | reason                                    |
          | public key | parameters must be absent                 |
          | signature  | SHA-256-or-stronger                       |

    Scenario: FIPS enforcement rejects inconsistent inner post-quantum signature parameters
        Given FIPS enforcement is "enabled"
        And a CA profile with synthetic post-quantum inner signature parameters only
        When the CA configuration is loaded
        Then FIPS enforcement rejects the profiles because "SHA-256-or-stronger"

    Scenario Outline: FIPS enforcement rejects non-pure and unsupported algorithm OIDs
        Given FIPS enforcement is "enabled"
        And a CA profile with synthetic <field> OID "<oid>"
        When the CA configuration is loaded
        Then FIPS enforcement rejects the profiles because "<reason>"

        Examples:
          | field      | oid                       | reason                           |
          | signature  | 2.16.840.1.101.3.4.3.32  | SHA-256-or-stronger              |
          | signature  | 2.16.840.1.101.3.4.3.35  | SHA-256-or-stronger              |
          | signature  | 2.16.840.1.101.3.4.4.1   | SHA-256-or-stronger              |
          | signature  | 2.16.840.1.114027.80.8.1.1 | SHA-256-or-stronger            |
          | public key | 2.16.840.1.101.3.4.3.32  | unsupported public key algorithm |
          | public key | 2.16.840.1.101.3.4.4.1   | unsupported public key algorithm |
          | public key | 2.16.840.1.114027.80.8.1.1 | unsupported public key algorithm |
