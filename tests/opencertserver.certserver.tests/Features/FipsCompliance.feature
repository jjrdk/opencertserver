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
