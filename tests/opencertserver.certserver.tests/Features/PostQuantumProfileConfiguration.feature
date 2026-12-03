@pq-profile-config
Feature: Post-quantum CA profile configuration
    Native post-quantum private keys are persisted in configured PKCS#12 files.
    No classical replacement is used when the platform cannot load these keys.

    Scenario Outline: Persisted post-quantum profiles reload their keys and configuration
        Given a persisted "<algorithm>" CA profile
        When the post-quantum profile is loaded twice through "<source>" configuration
        Then the reloaded post-quantum profile preserves its chains and issuance policies
        And the reloaded post-quantum private key signs a certificate

        Examples:
          | algorithm         | source       |
          | ML-DSA-44         | settings     |
          | ML-DSA-44         | command line |
          | SLH-DSA-SHA2-128f | settings     |
          | SLH-DSA-SHA2-128f | command line |

    Scenario Outline: Post-quantum profiles fail explicitly on unsupported platforms
        When an unsupported native "<family>" profile is configured
        Then post-quantum profile loading fails without a classical fallback

        Examples:
          | family  |
          | ml-dsa  |
          | slh-dsa |

    Scenario Outline: Invalid persisted post-quantum keys fail closed
        Given a persisted "ML-DSA-44" CA profile
        When the post-quantum profile is loaded with "<invalid>" configuration
        Then invalid post-quantum profile configuration is rejected

        Examples:
          | invalid        |
          | wrong password |
          | wrong family   |
