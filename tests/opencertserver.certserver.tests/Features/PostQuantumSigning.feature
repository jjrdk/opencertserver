@post-quantum
Feature: Post-quantum CA signing
  Issuer and subject algorithms are independent, and every issued signature is verified.

  Scenario Outline: Pure post-quantum signature OIDs and friendly names are registered
    Then post-quantum algorithm "<Algorithm>" has OID "<Oid>" and friendly name "<FriendlyName>"

    Examples:
      | Algorithm          | Oid                         | FriendlyName       |
      | ML-DSA-44          | 2.16.840.1.101.3.4.3.17     | id-ml-dsa-44       |
      | ML-DSA-65          | 2.16.840.1.101.3.4.3.18     | id-ml-dsa-65       |
      | ML-DSA-87          | 2.16.840.1.101.3.4.3.19     | id-ml-dsa-87       |
      | SLH-DSA-SHA2-128s  | 2.16.840.1.101.3.4.3.20     | SLH-DSA-SHA2-128s  |
      | SLH-DSA-SHA2-128f  | 2.16.840.1.101.3.4.3.21     | SLH-DSA-SHA2-128f  |
      | SLH-DSA-SHA2-192s  | 2.16.840.1.101.3.4.3.22     | SLH-DSA-SHA2-192s  |
      | SLH-DSA-SHA2-192f  | 2.16.840.1.101.3.4.3.23     | SLH-DSA-SHA2-192f  |
      | SLH-DSA-SHA2-256s  | 2.16.840.1.101.3.4.3.24     | SLH-DSA-SHA2-256s  |
      | SLH-DSA-SHA2-256f  | 2.16.840.1.101.3.4.3.25     | SLH-DSA-SHA2-256f  |
      | SLH-DSA-SHAKE-128s | 2.16.840.1.101.3.4.3.26     | SLH-DSA-SHAKE-128s |
      | SLH-DSA-SHAKE-128f | 2.16.840.1.101.3.4.3.27     | SLH-DSA-SHAKE-128f |
      | SLH-DSA-SHAKE-192s | 2.16.840.1.101.3.4.3.28     | SLH-DSA-SHAKE-192s |
      | SLH-DSA-SHAKE-192f | 2.16.840.1.101.3.4.3.29     | SLH-DSA-SHAKE-192f |
      | SLH-DSA-SHAKE-256s | 2.16.840.1.101.3.4.3.30     | SLH-DSA-SHAKE-256s |
      | SLH-DSA-SHAKE-256f | 2.16.840.1.101.3.4.3.31     | SLH-DSA-SHAKE-256f |

  Scenario Outline: Classical and post-quantum keys interoperate in both signing APIs
    Given a signing CA using "<Issuer>" and a CSR using "<Subject>"
    When the CA signs the post-quantum interoperability CSR through both APIs
    Then both interoperability certificates have valid issuer signatures and the requested public key
    And both interoperability certificates are persisted with their issuing profile

    Examples:
      | Issuer             | Subject            |
      | RSA                | ML-DSA-44          |
      | RSA                | ML-DSA-65          |
      | RSA                | ML-DSA-87          |
      | ECDSA              | ML-DSA-44          |
      | ECDSA              | ML-DSA-65          |
      | ECDSA              | ML-DSA-87          |
      | ML-DSA-44          | RSA                |
      | ML-DSA-65          | RSA                |
      | ML-DSA-87          | RSA                |
      | ML-DSA-44          | ECDSA              |
      | ML-DSA-65          | ECDSA              |
      | ML-DSA-87          | ECDSA              |
      | RSA                | SLH-DSA-SHA2-128f  |
      | ECDSA              | SLH-DSA-SHA2-128f  |
      | SLH-DSA-SHA2-128f  | RSA                |
      | SLH-DSA-SHA2-128f  | ECDSA              |
      | RSA                | SLH-DSA-SHAKE-128f |
      | ECDSA              | SLH-DSA-SHAKE-128f |
      | SLH-DSA-SHAKE-128f | RSA                |
      | SLH-DSA-SHAKE-128f | ECDSA              |
      | RSA                | SLH-DSA-SHA2-128s  |
      | ECDSA              | SLH-DSA-SHA2-128s  |
      | SLH-DSA-SHA2-128s  | RSA                |
      | SLH-DSA-SHA2-128s  | ECDSA              |
      | RSA                | SLH-DSA-SHA2-192s  |
      | ECDSA              | SLH-DSA-SHA2-192s  |
      | SLH-DSA-SHA2-192s  | RSA                |
      | SLH-DSA-SHA2-192s  | ECDSA              |
      | RSA                | SLH-DSA-SHA2-192f  |
      | ECDSA              | SLH-DSA-SHA2-192f  |
      | SLH-DSA-SHA2-192f  | RSA                |
      | SLH-DSA-SHA2-192f  | ECDSA              |
      | RSA                | SLH-DSA-SHA2-256s  |
      | ECDSA              | SLH-DSA-SHA2-256s  |
      | SLH-DSA-SHA2-256s  | RSA                |
      | SLH-DSA-SHA2-256s  | ECDSA              |
      | RSA                | SLH-DSA-SHA2-256f  |
      | ECDSA              | SLH-DSA-SHA2-256f  |
      | SLH-DSA-SHA2-256f  | RSA                |
      | SLH-DSA-SHA2-256f  | ECDSA              |
      | RSA                | SLH-DSA-SHAKE-128s |
      | ECDSA              | SLH-DSA-SHAKE-128s |
      | SLH-DSA-SHAKE-128s | RSA                |
      | SLH-DSA-SHAKE-128s | ECDSA              |
      | RSA                | SLH-DSA-SHAKE-192s |
      | ECDSA              | SLH-DSA-SHAKE-192s |
      | SLH-DSA-SHAKE-192s | RSA                |
      | SLH-DSA-SHAKE-192s | ECDSA              |
      | RSA                | SLH-DSA-SHAKE-192f |
      | ECDSA              | SLH-DSA-SHAKE-192f |
      | SLH-DSA-SHAKE-192f | RSA                |
      | SLH-DSA-SHAKE-192f | ECDSA              |
      | RSA                | SLH-DSA-SHAKE-256s |
      | ECDSA              | SLH-DSA-SHAKE-256s |
      | SLH-DSA-SHAKE-256s | RSA                |
      | SLH-DSA-SHAKE-256s | ECDSA              |
      | RSA                | SLH-DSA-SHAKE-256f |
      | ECDSA              | SLH-DSA-SHAKE-256f |
      | SLH-DSA-SHAKE-256f | RSA                |
      | SLH-DSA-SHAKE-256f | ECDSA              |
      | ML-DSA-65          | SLH-DSA-SHA2-128f  |
      | SLH-DSA-SHA2-128f  | ML-DSA-65          |

  Scenario Outline: Classical issuers preserve transformed post-quantum requests
    Given a signing CA using "<Issuer>" and a CSR using "<Subject>"
    When the CA signs the interoperability CSR after a request transformation
    Then both certificates retain the transformed subject and sanitized extensions

    Examples:
      | Issuer | Subject           |
      | RSA    | ML-DSA-65         |
      | ECDSA  | ML-DSA-65         |
      | RSA    | SLH-DSA-SHA2-128f |
      | ECDSA  | SLH-DSA-SHA2-128f |

  Scenario Outline: Re-enrollment accepts certificates signed by post-quantum CAs
    Given a signing CA using "<Issuer>" and a CSR using "RSA"
    When the CA signs the post-quantum interoperability CSR through both APIs
    And an interoperability certificate is re-enrolled
    Then the CA accepts the post-quantum re-enrollment

    Examples:
      | Issuer            |
      | ML-DSA-65         |
      | SLH-DSA-SHA2-128f |

  Scenario Outline: Every standardized parameter set signs and revokes certificates
    Given a signing CA using "<Algorithm>" and a CSR using "<Algorithm>"
    When the CA signs the post-quantum interoperability CSR through both APIs
    Then both interoperability certificates have valid issuer signatures and the requested public key
    When an interoperability certificate is revoked
    Then the post-quantum CRL signature verifies and includes the revoked serial
    And post-quantum CRLs reject substituted algorithms and parameters
    And the post-quantum private key survives PKCS8 persistence
    And the post-quantum OCSP response signature verifies

    Examples:
      | Algorithm          |
      | ML-DSA-44          |
      | ML-DSA-65          |
      | ML-DSA-87          |
      | SLH-DSA-SHA2-128s  |
      | SLH-DSA-SHA2-128f  |
      | SLH-DSA-SHA2-192s  |
      | SLH-DSA-SHA2-192f  |
      | SLH-DSA-SHA2-256s  |
      | SLH-DSA-SHA2-256f  |
      | SLH-DSA-SHAKE-128s |
      | SLH-DSA-SHAKE-128f |
      | SLH-DSA-SHAKE-192s |
      | SLH-DSA-SHAKE-192f |
      | SLH-DSA-SHAKE-256s |
      | SLH-DSA-SHAKE-256f |

  Scenario Outline: A tampered post-quantum CSR is never signed or persisted
    Given a signing CA using "RSA" and a CSR using "<Algorithm>"
    When the interoperability CSR signature is corrupted
    Then the CA rejects the interoperability CSR and persists no certificate

    Examples:
      | Algorithm          |
      | ML-DSA-65          |
      | SLH-DSA-SHA2-128f  |

  Scenario Outline: Rollover cross-signs classical and post-quantum CA keys
    Given a signing CA using "<Old>" and a CSR using "RSA"
    When the interoperability CA is rolled over to "<New>"
    Then the interoperability rollover certificates verify under their respective issuers

    Examples:
      | Old                | New                |
      | RSA                | ML-DSA-65          |
      | ML-DSA-65          | ECDSA              |
      | ECDSA              | SLH-DSA-SHA2-128f  |
      | SLH-DSA-SHA2-128f  | RSA                |

  Scenario Outline: Post-quantum certificates persist in relational inventory
    Given a post-quantum certificate store using "<Storage>"
    And a signing CA using "<Issuer>" and a CSR using "<Subject>"
    When the CA signs the post-quantum interoperability CSR through both APIs
    Then both interoperability certificates are persisted with their issuing profile
    And both interoperability certificates have valid issuer signatures and the requested public key

    Examples:
      | Storage    | Issuer             | Subject           |
      | postgresql | ML-DSA-65          | RSA               |
      | postgresql | ECDSA              | SLH-DSA-SHA2-128f |
      | mssql      | SLH-DSA-SHA2-128f  | ECDSA             |
      | mssql      | RSA                | ML-DSA-65         |
