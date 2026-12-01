# Embedded Disclosure Policy

An attestation provider can attach an **embedded disclosure policy** (EDP) to a document: the
conditions that a relying party has to meet to receive the document or some of its claims
(ETSI TS 119 472-3, clause 4.2.5). The **EUDI Wallet Core** library reads the policy from the issuer
metadata during issuance, stores it with the document, and evaluates it against each presentation
request. The application shows the result to the user, and the user decides whether to share.

This document describes the whole feature: where the policy comes from, how it is encoded and
read, how each kind of policy is evaluated, what the results mean, how an application uses them,
and which choices the library makes where the specifications leave room for interpretation. The
[README](README.md#embedded-disclosure-policies-etsi-ts-119-472-3) has a shorter, application-oriented
summary.

## Contents

- [Status](#status)
- [Overview](#overview)
- [Lifecycle](#lifecycle)
- [Policy encoding](#policy-encoding)
- [Reading the policy](#reading-the-policy)
- [What the library knows about the relying party](#what-the-library-knows-about-the-relying-party)
- [Evaluating `authorized_rp_ids`](#evaluating-authorized_rp_ids)
- [Evaluating `authorized_cert_subject_DNs`](#evaluating-authorized_cert_subject_dns)
- [Distinguished names](#distinguished-names)
- [Claim policies](#claim-policies)
- [Results](#results)
- [Using the evaluation in an application](#using-the-evaluation-in-an-application)
- [Configuration prerequisites](#configuration-prerequisites)
- [Security considerations](#security-considerations)
- [Interpretations and open points](#interpretations-and-open-points)
- [Guidance for attestation providers](#guidance-for-attestation-providers)
- [API reference](#api-reference)
- [References](#references)

## Status

- **Data model:** ETSI TS 119 472-3 V1.1.1, clause 4.2.5, defines the data model of the policy: a
  policy URI, one policy type (no restriction, authorized relying parties, or specific roots of
  trust), and optional extensions.
- **Encoding: provisional.** The specification does not define how the policy is encoded in the
  issuer metadata. The library reads the encoding described in [Policy encoding](#policy-encoding),
  which may change when an encoding is standardised.
- **Informative only.** The evaluation never blocks a presentation. It produces a result that the
  application shows to the user before the user approves the presentation.

## Overview

| Concern | Where it is handled |
|---|---|
| Publishing the policy | The attestation provider, in its OpenID4VCI issuer metadata |
| Storing the policy | The library, at issuance, in `IssuerMetadata.embeddedDisclosurePolicy` of the document |
| Authenticating the relying party | The reader authentication of the request (access certificate) and, for registered relying parties, the validation of the registration certificate |
| Evaluating the policy | `Document.evaluateDisclosurePolicy(request, claims)` |
| Informing the user | The application, in its consent screen |
| Deciding | The user |

The evaluation works in the same way for every kind of presentation request that the library
processes: proximity (ISO/IEC 18013-5), OpenID4VP with DCQL, and the Digital Credentials API (both
OpenID4VP and ISO mdoc requests). All of them give the evaluation the same inputs (see
[What the library knows about the relying party](#what-the-library-knows-about-the-relying-party)).

The evaluation is local: it reads the stored policy and the processed request, and makes no network
request. The `policy_uri` is not fetched.

## Lifecycle

```mermaid
sequenceDiagram
    participant AP as Attestation provider
    participant W as Wallet (library)
    participant App as Application
    participant RP as Relying party
    participant U as User

    AP->>W: Issuer metadata with embedded_disclosure_policy
    W->>W: Store the policy with the issued document
    RP->>W: Presentation request (access certificate, registration certificate)
    W->>W: Authenticate the relying party, validate its registration certificate
    W->>App: ProcessedRequest.Success
    App->>W: document.evaluateDisclosurePolicy(request, claims)
    W->>App: DisclosurePolicyEvaluation
    App->>U: Consent screen with the results
    U->>App: Approve or decline
```

1. **Issuance.** When a document is created from a credential offer, the library copies the
   `embedded_disclosure_policy` member of its credential configuration into
   `IssuerMetadata.embeddedDisclosurePolicy`, as received. No action is needed from the application.
2. **Storage.** The policy is a snapshot taken when the document is issued. A document issued before
   its issuer published a policy has none, and a policy that the issuer changes later reaches the
   wallet only with a new issuance of the document.
3. **Presentation.** The library processes the request, authenticates the relying party and, when
   configured, validates its registration certificate. The application then calls
   `evaluateDisclosurePolicy` for each document it is about to present, before the user approves
   the presentation (Commission Implementing Regulation (EU) 2024/2982, Article 3(9)).
4. **Consent.** The application shows the results. The user decides; the library does not block the
   response based on the result.

## Policy encoding

### Location

The policy is an optional member, `embedded_disclosure_policy`, of a credential configuration in the
OpenID4VCI credential issuer metadata. It is not a member defined by the credential format, so the
OpenID4VCI library passes it through with the other members that the format does not define.

```json
"credential_configurations_supported": {
  "eu.europa.ec.eudi.pid_mdoc": {
    "format": "mso_mdoc",
    "doctype": "eu.europa.ec.eudi.pid.1",
    "credential_metadata": { "...": "..." },
    "embedded_disclosure_policy": {
      "policy_uri": "https://issuer.example.com/edp/pid/v1",
      "policy": {
        "authorized_rp_ids": [
          "LEIXG-529900T8BM49AURSDO55, Service_1",
          "ORGID=VATGR-123456789, O=Example Shop SA, C=GR, CN=Example Shop"
        ]
      }
    }
  }
}
```

### Members

| Member | Required | Description |
|---|---|---|
| `policy_uri` | Yes | A non-blank string that identifies the policy. It is returned in the results; it is not fetched or validated as a URI |
| `policy` | Yes | The policy of the document: the string `"none"`, or an object with exactly one member, `authorized_rp_ids` or `authorized_cert_subject_DNs` |
| `extensions` | No | An object. Its member `specific_attribute_policies` holds policies of single claims (see [Claim policies](#claim-policies)). Other members of `extensions` are ignored |

Other members of `embedded_disclosure_policy` are ignored.

### Policy types

**No restriction**

```json
"policy": "none"
```

**Authorized relying parties.** Only the listed relying parties may receive the document. Each entry
is one of:

- `"<WRP identifier>, <service identifier>"`: a service of a relying party registered in the EUDI
  Wallet ecosystem;
- an RFC 4514 distinguished name: the subject of the access certificate of a relying party that is
  not registered in the EUDI Wallet ecosystem.

```json
"policy": {
  "authorized_rp_ids": [
    "LEIXG-529900T8BM49AURSDO55, Service_1",
    "ORGID=VATGR-123456789, O=Example Shop SA, C=GR, CN=Example Shop",
    "SN=TINGR-987654321, givenName=Maria, surname=Papadopoulou, C=GR"
  ]
}
```

**Specific roots of trust.** Only relying parties whose registration certificate was issued under
one of the listed certificates may receive the document.

```json
"policy": {
  "authorized_cert_subject_DNs": [
    "CN=Registrar Root CA, O=Ministerie BZK, C=NL"
  ]
}
```

**Claim policies** (extension). Policies for single claims, in the same form as `policy`:

```json
"extensions": {
  "specific_attribute_policies": {
    "eu.europa.ec.eudi.pid.1, family_name": "none",
    "eu.europa.ec.eudi.pid.1, portrait": { "authorized_rp_ids": ["LEIXG-529900T8BM49AURSDO55, Service_1"] }
  }
}
```

## Reading the policy

The policy is read when it is evaluated, not when it is stored, so the stored JSON is always the one
that the issuer published.

### Absent, `null` and malformed

| Stored value | Outcome |
|---|---|
| The credential configuration has no `embedded_disclosure_policy` | No policy: `NoPolicy` for the document and every claim |
| `"embedded_disclosure_policy": null` | Malformed: `CannotEvaluate(MALFORMED_POLICY)`. A `null` cannot be stored as such (it would read back as "no policy"), so it is stored as an empty object, which is not a valid policy |
| A value that is not a JSON object | Malformed |
| An object that breaks any rule below | Malformed |

A malformed policy gives `CannotEvaluate(MALFORMED_POLICY)` for the document **and for every
claim**, with no `policyUri`. One unreadable claim policy makes the whole policy malformed. See
[Interpretations and open points](#interpretations-and-open-points) for why it is not ignored.

### Validation rules

The policy is malformed when any of the following holds:

| Member | Malformed when |
|---|---|
| `policy_uri` | Absent, not a string, or blank |
| `policy` | Absent; a string other than `"none"`; an object with zero or more than one member; an object whose member is not `authorized_rp_ids` or `authorized_cert_subject_DNs` |
| `authorized_rp_ids` | Not an array; an element that is not a string; an entry that is neither a valid distinguished name nor a valid identifier pair (see below) |
| `authorized_cert_subject_DNs` | Not an array; an element that is not a string; an entry that is not a valid RFC 4514 distinguished name |
| `extensions` | Present but not an object |
| `specific_attribute_policies` | Present but not an object; a key without a comma, or with an empty part before or after the first comma; a value that is not a valid policy; two keys for the same claim after trimming (e.g. `"ns, a"` and `"ns ,a"`) |

Within the lists, entries are trimmed, and empty and duplicate entries are dropped. A list that is
left empty is valid and authorizes no relying party.

### Entries of `authorized_rp_ids`

An entry is classified by the text before its first comma:

- **It contains `=`:** the entry is a distinguished name. If it does not parse as one (for example a
  mistyped attribute name), the policy is malformed.
- **Otherwise:** the entry is a WRP identifier and a service identifier, split at the first comma
  and trimmed. Both parts must be non-empty. The service identifier may itself contain commas or
  `=`; only the text before the first comma decides.

The first attribute of a distinguished name always has a `=` before the first comma, and a WRP
identifier never contains `=`, so the two forms cannot be confused.

## What the library knows about the relying party

The evaluation uses only information that the library has verified while processing the request
(`RequestProcessor.ProcessedRequest.Success`):

| Input | Taken from | Available when |
|---|---|---|
| **Identifier of the access certificate** | The subject of the access certificate (leaf of the reader authentication chain): its `organizationIdentifier`, or for a natural person its `serialNumber` | The certificate chain is trusted (`trustMetadata` is not `null`), the request has a single requester identity, and the subject has exactly one value for the identifier |
| **Verified registration certificate** | `wrpRegistration` of the request, when it is `RegistrationCertificateResult.Verified` | Registration certificate validation is enabled and passed, **and** the access certificate is trusted |
| **Trusted path of the registration certificate's signer** | `RegistrationCertificateResult.Verified.trustedPath` | As above; see [Evaluating `authorized_cert_subject_DNs`](#evaluating-authorized_cert_subject_dns) |

**Why the registration certificate needs a trusted access certificate.** A registration certificate
is bound to the access certificate only by the relying party's identifier (ETSI TS 119 475,
GEN-5.1.1-03: "the linkage between the certificates shall rely solely on the matching identifier").
That binding only means something when the access certificate itself is trusted. When it is not, the
registration certificate is not used, and policies that need it give
`CannotEvaluate(RELYING_PARTY_NOT_IDENTIFIED)`.

**Requests with several requester identities** (for example an ISO/IEC 18013-5 request whose document
requests are signed by different readers) have no single relying party, so no access certificate
identifier is used.

**Intermediaries.** When a relying party acts through an intermediary, the intermediary authenticates
with its own access certificate and presents the registration certificate of the relying party it
acts for (ETSI TS 119 475, clause 4.5). The registration certificate names the relying party in its
`sub` and the intermediary separately (clause 5.2.4, NOTE 2: "The sub field always identifies the
relying party or the final relying party in case of intermediated transactions"). The access
certificate has no intermediary field (Annex E, Table E.2). The library reads the intermediary from
the registration certificate and checks that it is the holder of the access certificate (see
[REGISTRATION_CERTIFICATE.md](REGISTRATION_CERTIFICATE.md)).

## Evaluating `authorized_rp_ids`

### Matching an entry

| Entry | Matches when | Needs |
|---|---|---|
| `"<WRP identifier>, <service identifier>"` | The WRP identifier is equal to the `sub` of the verified registration certificate. With an intermediary, the `sub` is the intermediated relying party, so the actual relying party is matched | A verified registration certificate |
| Distinguished name | The identifier in the name (`ORGID`, or `SN` when there is no `ORGID`) has the same attribute type and the same value as the identifier of the trusted access certificate, **and** the registration certificate does not name an intermediary | A trusted access certificate with an identifier |

Values are compared exactly, including case.

**The service identifier is not compared.** The service identifier is registered with the Registrar,
but no certificate that the relying party presents carries it. An entry therefore authorizes every
service of that relying party.

**Only the identifier of a distinguished name is compared.** Other attributes (`CN`, `O`, `C`, ...)
are ignored, so a relying party that renames a service, or whose certificate is renewed with a
different common name, keeps matching. The organization identifier and the serial number are the
attributes that distinguish a relying party (ETSI TS 119 472-3, clause 4.2.5.2). A name with no
identifier, or with more than one value for it, is a valid entry but matches no relying party.

**Distinguished names are not matched when an intermediary is involved.** The access certificate is
then the intermediary's, so comparing it would check the intermediary rather than the relying party
(the note to ARF requirement AS-WP-43-002 treats the intermediary as not relevant for an EDP). The
relying party's own identifier, from the registration certificate, is not compared with
distinguished name entries: the distinguished name form is meant for relying parties that are not
registered, and a registered relying party behind an intermediary is expected to be listed by its WRP
identifier.

**Non-registered relying parties behind an intermediary.** A relying party that is not registered
has no registration certificate, and in the EUDI Wallet framework only the registration certificate
identifies an intermediary. If such a relying party sends its requests through a service provider,
the wallet cannot know: the distinguished name entries are compared with the service provider's
access certificate, and an authorized relying party gets `NotSatisfied`. No certificate gives the
wallet the information needed to do better.

### Decision

The result is decided in this order:

1. **`Satisfied`** when at least one entry matches.
2. **`CannotEvaluate`** when an entry that did not match could not be checked:
   - a WRP entry, and there is no usable registration certificate: `RELYING_PARTY_NOT_IDENTIFIED`
     when the request has a verified registration certificate but its access certificate is not
     trusted, otherwise `REGISTRATION_CERTIFICATE_NOT_VERIFIED`;
   - a distinguished name entry, and there is no trusted access certificate identifier:
     `RELYING_PARTY_NOT_IDENTIFIED`.
3. **`NotSatisfied`** otherwise.

A relying party that cannot be checked therefore never gets `NotSatisfied`, and a relying party that
leaves out its registration certificate never gets `Satisfied` for a WRP entry.

### Examples

| Policy entries | Request | Result |
|---|---|---|
| `LEIXG-1, Svc` | Trusted access certificate, verified registration certificate with `sub` `LEIXG-1` | `Satisfied` |
| `LEIXG-1, Svc` | Same, `sub` `LEIXG-2` | `NotSatisfied` |
| `LEIXG-1, Svc` | Trusted access certificate, no registration certificate | `CannotEvaluate(REGISTRATION_CERTIFICATE_NOT_VERIFIED)` |
| `LEIXG-1, Svc` | Untrusted access certificate, registration certificate valid | `CannotEvaluate(RELYING_PARTY_NOT_IDENTIFIED)` |
| `ORGID=VATGR-1, CN=Shop` | Trusted access certificate with `organizationIdentifier=VATGR-1, CN=Shop Online` | `Satisfied` (only the identifier is compared) |
| `ORGID=VATGR-1, CN=Shop` | Trusted access certificate with `serialNumber=VATGR-1` | `NotSatisfied` (different attribute type) |
| `ORGID=VATGR-1, CN=Shop` | Untrusted access certificate | `CannotEvaluate(RELYING_PARTY_NOT_IDENTIFIED)` |
| `ORGID=VATGR-1, CN=Shop` | Trusted access certificate of an intermediary with `ORGID=VATGR-1`; registration certificate names that intermediary | `NotSatisfied` |
| `LEIXG-1, Svc` | Intermediary's access certificate; registration certificate with `sub` `LEIXG-1` naming the intermediary | `Satisfied` |

## Evaluating `authorized_cert_subject_DNs`

### The trusted path

The policy names the certificates under which a relying party's registration certificate must have
been issued. The library compares the names with the **trusted path** of the registration
certificate's signer: the certification path that the trust validation established, from the signer
first to the trust anchor last. It is available as
`RegistrationCertificateResult.Verified.trustedPath`.

The path is the result of the validation, not the chain that the relying party sent:

- **Configured certificates** (`configureWrpRegistrationTrust`): PKIX validation against the
  configured certificates. The path ends with the configured certificate that anchors it. When the
  chain contains a configured certificate, validation stops there, and certificates after it are not
  part of the path.
- **ETSI trusted lists** (`configureEtsiTrust`): the trust anchor returned by the validation ends the
  path. When the anchor certificate is in the chain (for example with direct trust, where the signer
  is itself the anchor), the path is cut there. Otherwise, the path runs up to the first certificate
  of the chain that names the anchor as issuer and whose signature verifies with the anchor's key,
  followed by the anchor.

Certificates that the relying party appends beyond the trust anchor are therefore never compared, and
a certificate that only claims to be issued by the anchor does not link to it.

### Matching

The policy is satisfied when one of its names is equal (see [Distinguished names](#distinguished-names))
to:

- the subject of a certificate in the trusted path, the trust anchor included; or
- the issuer named in the signer certificate.

With a full path, the signer's issuer is already the next certificate of the path. The issuer name
matters when only the signer is known (see below): the issuer certificate is then missing, but the
name is still reliable, since the signer was validated only if it verifies with the key of a
certificate or anchor of that name.

### When only the signer is known

The trust anchor cannot always be placed in the path: an ETSI trust anchor can be given as a name and
a key without a certificate, and a chain may not link to the anchor certificate through any of its
certificates. The path then holds only the signer, and only the subjects of the signer and of its
issuer are compared. A policy that names a certificate further up does not match, and the result is
`NotSatisfied`.

### What the anchor is

The anchor is the certificate that the wallet trusts, so a policy can name a certificate above it only
if that certificate is the anchor or below it. In particular, when the wallet is configured to trust
an intermediate CA of a Registrar rather than its root, a policy that names the root does not match.

### Decision

| Situation | Result |
|---|---|
| No usable registration certificate (none, not verified, or access certificate not trusted) | `CannotEvaluate`: `RELYING_PARTY_NOT_IDENTIFIED` when a verified registration certificate exists but the access certificate is not trusted, otherwise `REGISTRATION_CERTIFICATE_NOT_VERIFIED` |
| Verified registration certificate without a trusted path | `CannotEvaluate(REGISTRATION_CERTIFICATE_NOT_VERIFIED)` |
| A name matches | `Satisfied` |
| Otherwise | `NotSatisfied` |

## Distinguished names

Distinguished names in a policy are RFC 4514 strings.

**Attribute names.** The usual names are accepted (`CN`, `O`, `OU`, `C`, `L`, `ST`, `givenName`,
`surname`, `organizationIdentifier`, `serialNumber`, ..., or an OID such as `2.5.4.97`). Two names
follow ETSI TS 119 472-3, clause 4.2.5.2:

| Name | Attribute |
|---|---|
| `ORGID` | organizationIdentifier (2.5.4.97) |
| `SN` | serialNumber (2.5.4.5) |

`SN` is therefore **not** the surname; write the surname as `surname`. Write the given name as
`givenName` (the short form `GN` is not recognised, and makes the policy malformed). An unknown
attribute name makes the policy malformed.

**Comparison.** Names are compared as X.500 names: attribute values ignore case and repeated spaces,
and the attributes may be listed in the same or in the reverse order (RFC 4514 lists the most
specific attribute first; certificates encode it last). The identifier comparison for
`authorized_rp_ids` (see above) is stricter: only the identifier is compared, and exactly.

## Claim policies

`extensions.specific_attribute_policies` sets policies for single claims. For a claim it applies to,
it replaces the policy of the document in either direction: it can allow a claim that the policy of
the document does not allow, or restrict one that the policy of the document allows.

### Keys

Each key is `"<namespace or vct>, <attribute identifier>"`, split at the first comma and trimmed.

| Format | First part | Attribute identifier | Compared with |
|---|---|---|---|
| ISO/IEC 18013-5 (mdoc) | The namespace | The data element identifier | The namespace and data element of the requested claim, exactly |
| SD-JWT VC | The `vct` of the document | The claim name; nested claims are separated by `.`, as in the attestation rulebook (`address.street_address`) | The `vct` of the document, exactly, and the claim path of the requested claim |

A claim policy whose first part matches neither the namespaces nor the `vct` of the document is never
applied, and is not an error. A claim name that itself contains `.` cannot be addressed.

### Which policies apply to a claim

**mdoc.** The claim policy for the namespace and data element of the claim applies; otherwise the
policy of the document applies.

**SD-JWT VC.** Claims nest, and presenting a claim presents the claims inside it. Array elements of
the claim path (indexes and the "all elements" wildcard) are skipped, so `addresses[0].street` and
`addresses[*].street` both have the path `addresses.street`.

- **Downward:** the claim policy whose path is the claim's path, or else the longest beginning of
  it, applies to the claim. A policy for `address` applies to a request for `address.street_address`,
  unless there is a policy for `address.street_address` itself. When none applies, the policy of the
  document applies.
- **Upward:** the claim policies whose path continues the claim's path also apply. A policy for
  `address.street_address` applies to a request for `address`, since `address` contains it.

The result of a claim is the **least favourable** result of all the policies that apply to it.

### Example

Policy of the document: `{"authorized_rp_ids": ["LEIXG-2, Svc"]}`. Claim policies for vct
`urn:eudi:pid:1`: `address` is `"none"`, `address.country` is `{"authorized_rp_ids": ["LEIXG-3, Svc"]}`.
Relying party: `LEIXG-1`, verified.

| Requested claim | Policies that apply | Result |
|---|---|---|
| `given_name` | Document | `NotSatisfied` |
| `address.street_address` | `address` (longest beginning) | `NoPolicy` |
| `address.country` | `address.country` | `NotSatisfied` |
| `address` | `address`, and `address.country` (nested) | `NotSatisfied` |

## Results

### Types

| Result | Meaning |
|---|---|
| `NoPolicy` | The document has no policy, or the policy that applies sets no restriction (`"none"`) |
| `Satisfied` | The relying party meets the policy |
| `NotSatisfied(policyUri)` | The relying party does not meet the policy |
| `CannotEvaluate(reason, policyUri)` | The policy could not be evaluated; `policyUri` is `null` only when the policy is malformed |

The results carry only what the application shows to the user, not the rules of the policy, so an
application cannot display the list of authorized relying parties.

### Reasons

| Reason | Arises when |
|---|---|
| `MALFORMED_POLICY` | The stored policy does not follow the encoding (see [Validation rules](#validation-rules)) |
| `RELYING_PARTY_NOT_IDENTIFIED` | The policy needs the relying party to be authenticated, and the request has no trusted access certificate with a single identifier, or several requester identities. Also when the request has a verified registration certificate but its access certificate is not trusted |
| `REGISTRATION_CERTIFICATE_NOT_VERIFIED` | The policy lists WRP identifiers or certificate subjects, and the request has no verified registration certificate, or the trusted path of its signer is not available |

### Ordering and aggregation

From the least to the most favourable: `NotSatisfied`, `CannotEvaluate`, `Satisfied`, `NoPolicy`.

- `claimResults` has one entry for each claim passed in: the least favourable result of the policies
  that apply to it.
- `documentResult` is the least favourable of `claimResults`, or the result of the policy of the
  document when no claims are passed.

`CannotEvaluate` ranks just after `NotSatisfied` so that a relying party cannot improve its result by
leaving out its registration certificate: it gets `CannotEvaluate`, which an application should show
with the same weight as `NotSatisfied`.

## Using the evaluation in an application

```kotlin
is TransferEvent.RequestReceived -> {
    val success = event.processedRequest.getOrThrow()
        as RequestProcessor.ProcessedRequest.Success
    val selection = success.presentmentSelections[userSelectedIndex]

    // One evaluation per document that the selection would present.
    val evaluations: Map<String, DisclosurePolicyEvaluation?> = selection.matches
        .groupBy { it.credential.document.identifier }
        .mapValues { (documentId, matches) ->
            wallet.getDocumentById(documentId)?.evaluateDisclosurePolicy(
                request = success,
                claims = matches.flatMap { it.claims.keys },
            )
        }

    // Show the results in the consent UI, then generate the response as usual.
}
```

**Which claims to pass.** Pass the claims of the document that the presentment selection would
present. Claims are required:

- An **empty list** means that the request selects none of the document's selectively disclosable
  claims, for example a DCQL credential query without `claims` (OpenID4VP 1.0, clause 6.4.1). Only the
  policy of the document is then evaluated.
- A claim that the request does not name is not evaluated, even when it is presented because the
  issuer did not make it selectively disclosable.
- Evaluate again when the user changes the selection, since the claims change.

**What to show.**

| Result | Suggested UI |
|---|---|
| `NoPolicy`, `Satisfied` | Nothing |
| `NotSatisfied` | A warning, e.g. "The issuer of your *document* does not want you to share it with *relying party*" |
| `CannotEvaluate` | A warning of the same weight, e.g. "The issuer's sharing policy for your *document* could not be checked" |

Show a warning per claim where `claimResults` differs from `documentResult`, if the consent screen
lists claims. The result never prevents the user from sharing.

## Configuration prerequisites

| Policy | Needs |
|---|---|
| `"none"` | Nothing |
| `authorized_rp_ids` with distinguished names | Reader authentication with trust configured (`configureReaderTrustStore`, `configureReaderAuthentication` or ETSI trusted lists), so that `trustMetadata` is set |
| `authorized_rp_ids` with WRP identifiers | The above, plus relying party registration certificate validation with trust configured (`configureWrpRegistrationTrust` or ETSI trusted lists); see [REGISTRATION_CERTIFICATE.md](REGISTRATION_CERTIFICATE.md#trust-for-registration-certificates) |
| `authorized_cert_subject_DNs` | The same as WRP identifiers |

Without them, the policies that need them give `CannotEvaluate`.

## Security considerations

- **Source of the policy.** The policy is part of the issuer metadata, fetched from the credential
  issuer over HTTPS. It is not part of the credential and is not signed by the credential. When the
  issuer publishes signed metadata and the wallet verifies it (README,
  [Signed Issuer Metadata Verification](README.md#signed-issuer-metadata-verification)), the policy is
  covered by that signature.
- **Only verified facts are compared.** Access certificate identifiers come from trusted access
  certificates only; WRP identifiers come from verified registration certificates bound to a trusted
  access certificate; certificate subjects come from the trusted path that the validation established.
  Nothing that the relying party merely claims is compared.
- **Forged and appended certificates.** The trusted path ends at the trust anchor. A certificate
  appended after it, or one that names the anchor as issuer without being signed by it, is not part of
  the path, so it cannot satisfy a policy.
- **Fail-closed results.** When something cannot be checked, the result is `CannotEvaluate`, never
  `Satisfied`. A malformed policy is reported, not ignored.
- **Revocation.** The registration certificate and its signer path are validated with the configured
  revocation policy (see [REGISTRATION_CERTIFICATE.md](REGISTRATION_CERTIFICATE.md)).
- **Not an enforcement mechanism.** The EDP informs the user. A wallet that must refuse a presentation
  needs a separate decision in the application.

## Interpretations and open points

These are choices the library makes where the specifications are silent or leave room for
interpretation. They are listed so that they can be reviewed.

| Topic | Choice | Rationale |
|---|---|---|
| Encoding | `embedded_disclosure_policy` in the credential configuration, with `policy_uri`, `policy` and `extensions.specific_attribute_policies` | ETSI TS 119 472-3 V1.1.1 defines the data model only |
| Malformed policies | `CannotEvaluate(MALFORMED_POLICY)` for the document and every claim | Ignoring a malformed policy would silently hide the issuer's restriction. Treating it as absent instead is a single change in the library, should that be preferred |
| `null` policy | Malformed, not absent | The issuer published the member; a `null` is not a policy |
| Service identifier | Not compared | Registered with the Registrar, but carried by no certificate that the relying party presents |
| Distinguished name entries | Only the identifier (`ORGID`, or `SN`), type and value | The attributes that distinguish a relying party (ETSI TS 119 472-3, clause 4.2.5.2); other attributes change without the relying party changing |
| Non-registered relying parties | Matched by the identifier of the trusted access certificate, and not matched with an intermediary | The access certificate is the only certificate that carries the relying party's own name; an intermediary's access certificate names the intermediary |
| Registration certificate without a trusted access certificate | Not used | The two are bound by the identifier only (ETSI TS 119 475, GEN-5.1.1-03) |
| `authorized_cert_subject_DNs` | Compared with the validated path, anchor included | "Issued, directly or indirectly, by" the named certificate; the validated path is the only chain that is known to be genuine |
| `CannotEvaluate` ranking | Less favourable than `Satisfied` | A relying party must not improve its result by withholding its registration certificate |
| SD-JWT VC claim paths | `.`-separated, array elements skipped, applied downward and upward | The attestation rulebooks name nested claims with `.`; presenting a claim presents what it contains |

**Known gap.** The library reads the intermediary of a registration certificate from an
`intermediary` claim (`sub`, `sname`). ETSI TS 119 475 V1.1.1 encodes the same information as an
`act` claim with a nested `sub` (clause 5.2.4, GEN-5.2.4-09). A registration certificate in the
latter form is read without an intermediary, which affects distinguished name entries of
`authorized_rp_ids`.

## Guidance for attestation providers

- Publish the policy in each credential configuration it applies to; mdoc and SD-JWT VC
  configurations of the same attestation need it separately.
- Give every version of a policy its own `policy_uri`; wallets show it, and documents keep the policy
  they were issued with until they are issued again.
- List registered relying parties by WRP identifier and service identifier. Use distinguished names
  only for relying parties that are not registered, and include their `ORGID` (or `SN`).
- Write distinguished names with the attribute names above (`ORGID`, `SN`, `givenName`, `surname`),
  and check them: an unreadable name makes the whole policy unusable.
- Name in `authorized_cert_subject_DNs` a certificate that wallets trust or one below it, such as the
  Registrar's root as published in the trusted lists.
- For SD-JWT VC claim policies, use the exact `vct` of the credential configuration.

## API reference

| API | Module | Description |
|---|---|---|
| `Document.evaluateDisclosurePolicy(request, claims)` | wallet-core | Evaluates the policy of the document for a processed request |
| `DisclosurePolicyEvaluation` | wallet-core | `documentResult` and `claimResults` |
| `DisclosurePolicyResult` | wallet-core | `NoPolicy`, `Satisfied`, `NotSatisfied`, `CannotEvaluate` |
| `DisclosurePolicyResult.CannotEvaluate.Reason` | wallet-core | `MALFORMED_POLICY`, `RELYING_PARTY_NOT_IDENTIFIED`, `REGISTRATION_CERTIFICATE_NOT_VERIFIED` |
| `IssuerMetadata.embeddedDisclosurePolicy` | document-manager | The policy as stored, as JSON |
| `RegistrationCertificateResult.Verified.trustedPath` | wallet-core | The validated path of the registration certificate's signer, signer first and trust anchor last |
| `CertificateTrust.trustedPath(chain)` | wallet-core | Returns the validated path of a chain; the default returns only the leaf certificate |
| `ReaderTrustStore.validatedCertificationTrustPath(chain)` | transfer-manager | Returns the validated path of a chain; the default returns only the leaf certificate |

The parsed policy model (`EmbeddedDisclosurePolicy`, `PolicyType`, `AuthorizedRelyingParty`,
`ClaimPolicy`) is internal, so that the provisional encoding can change without breaking the API.

The behaviour described here is covered by `EmbeddedDisclosurePolicyTest`, `RegistrationTrustTest`,
`WrprcAuthenticatorTest` (wallet-core) and `ReaderTrustStoreImplTest` (transfer-manager).

## References

- ETSI TS 119 472-3 V1.1.1, clause 4.2.5: embedded disclosure policy data model.
- ETSI TS 119 475 V1.1.1: wallet-relying party access and registration certificates; clause 4.5
  (intermediaries), clause 5.1.1 (linkage by identifier), clause 5.2.4 (registration certificate
  `sub` and intermediary), Annex E (attributes of each certificate).
- Commission Implementing Regulation (EU) 2024/2979, Article 10: embedded disclosure policies in the
  wallet.
- Commission Implementing Regulation (EU) 2024/2982, Article 3(9): informing the user before the
  presentation.
- EUDI Wallet Architecture and Reference Framework, the note to requirement AS-WP-43-002
  (intermediaries).
- RFC 4514: string representation of distinguished names.
- OpenID for Verifiable Presentations 1.0, clause 6.4.1: DCQL credential queries without `claims`.
