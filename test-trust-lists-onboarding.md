# Add your test certificates to the Reference Implementation trust lists

Member States and connected third parties can request the inclusion of their test Root CA certificates in the trust lists used by the EUDI Wallet Reference Implementation (RI). This allows them to test interoperability with the RI using certificates issued under their own test PKI.

**Send requests to `CNECT-European-Digital-Identity-Cooperation-Group@ec.europa.eu`.** Please allow a few business days for processing. Use the same address if you need help choosing a list or preparing your request.

## RI lists and Launchpad test lists are separate

**This page and the submission procedure below concern the Reference Implementation lists.** They are separate from the test lists used for Launchpad on `eidas.ec.europa.eu`.

| Environment | Where to find the lists |
| --- | --- |
| Reference Implementation — the lists covered by this page | `https://trustedlist.serviceproviders.eudiw.dev/` |
| Launchpad test lists | `https://development.eidas.ec.europa.eu/efda/home` |

For requests under this initiative, identify the target list using the **RI portal**. Inclusion in one environment does not imply inclusion in the other. If you also need to use the Launchpad test lists, follow the instructions for that environment.

## Where to find the lists

The URLs of the lists used by the RI are published at `https://trustedlist.serviceproviders.eudiw.dev/`:

- **Lists of Trusted Entities (LoTEs):** contain trust information for the provider categories listed below.
- **Trusted Lists (TLs):** contain trust-service information and the associated certificates.
- **List of Trusted Lists (LoTL):** references the test TLs and their signing certificates.

If your country's test TL is not yet listed, indicate the country and intended certificate or service type in your request so that the appropriate target can be identified.

## Standards

The relevant ETSI specifications are:

| Lists | Standard | Scope |
| --- | --- | --- |
| LoTEs | [ETSI TS 119 602 — Lists of trusted entities; Data model](https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/01.01.01_60/ts_119602v010101p.pdf) | Defines the data model for lists of trusted entities. |
| TLs and LoTL | [ETSI TS 119 612 — Trusted Lists](https://www.etsi.org/deliver/etsi_TS/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf) | Defines the structure and requirements for trusted lists, including pointers to other trusted lists. |

The links above refer to published editions of the specifications. For integration, check the version and profile supported by the RI component you are using.

## Request inclusion of a test Root CA

Email the following to **`CNECT-European-Digital-Identity-Cooperation-Group@ec.europa.eu`**:

- Your test Root CA certificate in **PEM format**.
- The **Member State and organisation name**.
- A **technical contact email address**.
- The **certificate purpose and target list**, as described below. If the same Root CA supports multiple roles, identify each role explicitly.

For a **LoTE**, specify the relevant provider category:

| Provider category | Certificates covered by the test Root CA |
| --- | --- |
| PID providers | PID signing certificates. |
| PuB-EAA providers | Attestation signing certificates for public sector bodies issuing attestations based on authentic sources. |
| Registrars and registers | Certificates used to sign or seal register data. |
| Wallet providers | Wallet attestation signing certificates. |
| WRPAC providers | Wallet relying party access certificates. |
| WRPRC providers | Wallet relying party registration certificates. |

For a **test TL**, specify the target list by **name or URL** and the **certificate or trust-service type** concerned.

## Request inclusion of your own national test TL

If you host a national test TL and want it referenced in the RI test LoTL, send the following to the same email address:

- The Member State and organisation name.
- A technical contact email address.
- The **URL of your national test TL**.
- Its **signing certificate(s) in PEM format**.

Specify that you are requesting the addition of an externally hosted national test TL to the RI test LoTL.

## What happens after inclusion

For a Root CA request, the certificate is added to the relevant test LoTE or TL. For an externally hosted national test TL, its URL and signing certificate(s) are added to the test LoTL.

Components using these lists can then use the published entries when validating certificates in interoperability tests. Each component must be configured to use the appropriate lists and refresh them to pick up new entries. Inclusion alone does not guarantee successful interoperability.

## Use the lists in your integration

Obtain the list URLs from the RI trust-list portal at `https://trustedlist.serviceproviders.eudiw.dev/` and configure your wallet or service to use the relevant test lists. Follow your component's documentation for list-signature verification, certificate validation and list refresh. The test LoTL provides references to the test TLs; LoTEs are selected according to the provider category.

**These lists are exclusively for testing. Inclusion does not confer qualified status or constitute formal notification, certification, or recognition under eIDAS.**
