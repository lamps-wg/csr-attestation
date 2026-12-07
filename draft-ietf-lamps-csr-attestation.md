---
title: "Use of Remote Attestation with Certificate Signing Requests"
abbrev: "Remote Attestation with CSRs"
category: std

docname: draft-ietf-lamps-csr-attestation-latest
submissiontype: IETF
number:
date:
consensus: true
v: 3
# area: AREA
# workgroup: WG Working Group
keyword:
 - PKI
 - PKCS#10
 - CRMF
 - Attestation
 - Certificate Signing Requests
venue:
#  group: LAMPS
#  type: Working Group
#  mail: spasm@ietf.org
#  arch: https://datatracker.ietf.org/wg/lamps/about/
  github: "lamps-wg/csr-attestation"
  latest: "https://lamps-wg.github.io/csr-attestation/draft-ietf-lamps-csr-attestation.html"

author:
  -
    ins: M. Ounsworth
    name: Mike Ounsworth
    org: Cryptic Forest Software
    abbrev: Cryptic Forest
    city: Sioux Lookout, Ontario
    country: Canada
    email: mike@ounsworth.ca
  -
    name: Hannes Tschofenig
    organization: Siemens
    country: Germany
    email: Hannes.Tschofenig@gmx.net
  -
    name: Henk Birkholz
    org: Fraunhofer SIT
    abbrev: Fraunhofer SIT
    email: henk.birkholz@sit.fraunhofer.de
    street: Rheinstrasse 75
    code: '64295'
    city: Darmstadt
    country: Germany
  -
    ins: M. Wiseman
    name: Monty Wiseman
    org: Independent
    country: United States
    email: montywiseman32@gmail.com
  -
    ins: N. Smith
    name: Ned Smith
    country: United States
    email: ned.smith.ietf@gmail.com

normative:
  RFC9334:
  RFC6268:
  RFC5911:
  RFC5912:
  RFC4211:
  RFC2986:
  RFC5280:
  X680:
    title: "Information technology - Abstract Syntax Notation One (ASN.1): Specification of basic notation"
    author:
      org: ITU-T
    date: 2021-02
    seriesinfo:
      ITU-T Recommendation: X.680
    target: https://www.itu.int/rec/T-REC-X.680-202102-I/en
  X681:
    title: "Information technology - Abstract Syntax Notation One (ASN.1): Information object specification"
    author:
      org: ITU-T
    date: 2021-02
    seriesinfo:
      ITU-T Recommendation: X.681
    target: https://www.itu.int/rec/T-REC-X.681-202102-I/en
  X682:
    title: "Information technology - Abstract Syntax Notation One (ASN.1): Constraint specification"
    author:
      org: ITU-T
    date: 2021-02
    seriesinfo:
      ITU-T Recommendation: X.682
    target: https://www.itu.int/rec/T-REC-X.682-202102-I/en

informative:
  I-D.ietf-lamps-attestation-freshness:
  RFC3647:
  RFC6025:
  RFC7030:
  RFC9810:
  RFC10002:
  RFC9999:
  RFC9683:
  CSBR:
    author:
      org: CA/Browser Forum
    title: Baseline Requirements for Code-Signing Certificates, v.3.11.0
    date: June 16, 2026
    target: https://cabforum.org/uploads/CA-Browser-Forum-CSCBR-3.11.0.pdf
  SampleData:
    title: "CSR Attestation Sample Data"
    target: https://github.com/lamps-wg/csr-attestation-examples

--- abstract

Certification Authorities (CAs) issuing certificates to Public Key Infrastructure (PKI) end entities may require a certificate signing request (CSR) to include additional verifiable information to confirm policy compliance. For example, a CA may require an end entity to demonstrate that the private key corresponding to a CSR's public key is secured by a hardware security module (HSM), is not exportable, etc. The process of generating, transmitting, and verifying  additional information required by the CA is called remote attestation. While various
 aspects of remote attestation have been standardized, a variety of proprietary mechanisms are in use, particularly regarding protection of private keys.


This specification defines ASN.1 structures which may carry attestation data for PKCS#10 and Certificate
Request Message Format (CRMF) messages. Both standardized and proprietary attestation formats are supported by this specification.

--- middle

# Introduction {#intro}

Certification Authorities or Registration Authorities (CA/RAs) issuing certificates to PKI end entities may require that a certificate signing request (CSR) include verifiable attestations. These attestations can contain claims regarding the platform used by the end entity to generate the key pair for which a certificate is sought. These claims can also include attributes of the key pair with respect to its protection, use, and extractability. A prominent example of the need for remote attestation in certificate enrollment is the Code-Signing Baseline Requirements (CSBR) document maintained by the CA/Browser Forum [CSBR]. Section 6.2.7.4.2 of [CSBR] requires CAs to "ensure that the Subscriber's Private Key is generated, stored, and used in a suitable Hardware Crypto Module", and lists among the acceptable methods of verification that the Subscriber "counter-signs certificate requests that can be verified by using a manufacturer's certificate, commonly known as key attestation". This requirement is a natural fit to enforce via remote attestation.

This specification defines a PKCS#10 attribute [RFC2986] and a Certificate Request Message Format (CRMF) control [RFC4211] that allow for conveyance of verifiable attestations in Certificate Signing Requests (CSRs). Given several standard and proprietary remote attestation technologies are in use, this specification is intended to be as technology-agnostic as is feasible with respect to implemented and future remote attestation technologies. This aligns with the fact that a CA may wish to provide support for a variety of types of devices but cannot dictate what format a device uses to represent attestations.  However, if a certificate requester does not include the number and types of attestations required by the CA, it is unlikely the requester will receive the requested certificate.

While CSRs are defined using Abstract Syntax Notation One (ASN.1), attestations may be defined using any data description language, e.g., ASN.1 or Concise Data Description Language (CDDL), and represented using any type of encoding, including Distinguished Encoding Rules (DER), Concise Binary Object Representation (CBOR), JavaScript Object Notation (JSON). The requirements for carrying attestation formats not defined using ASN.1 are specified in {{sec-attestation-bundle}}.

# Relationship to the RATS Architecture

This document uses the terminology, architecture, and topological patterns defined in the Remote ATtestation procedureS (RATS) architecture {{RFC9334}}. It specifies how attestation statements are conveyed in certificate signing requests and supports both standardized and proprietary attestation formats.

In its simplest topological model, attestations are generated by the certificate requester and verified by the CA/RA. Section 5 of {{RFC9334}} defines topological patterns that are more complex,
including the background check model and the passport model.  This
document may be applied to instantiating any of these topological
models for CSR processing, provided the required security
requirements specific to the context of certificate issuance are
satisfied.

{{Section 4.1 of RFC9334}} defines several roles that originate, forward or process attestation statements (also see {{Section 1.2 of RFC9683}}): the Attester, Endorser, Relying Party, and Verifier. Attestation statements, such as Evidence, may be directed to an entity taking at least one of these roles, including to a CA/RA acting as a Verifier.
A CA/RA may also forward attestation statements to a Verifier for appraisal. Each attestation statement may contain one or more claims, including claims that may be required by an RA or CA. Attestation statements transmitted by these parties are defined in {{Section 8 of RFC9334}} as the "conceptual messages" Evidence, Endorsement, and Attestation Results. The structure defined in this specification may be used by any of the roles that originate attestation statements, and is equally applicable to these three conceptual messages.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document re-uses the terms defined in {{RFC9334}} related to remote
attestation. Readers of this document are assumed to be familiar with
the following terms defined in {{RFC9334}}: Evidence, Endorsement, Claim, Attestation Result (AR), Attester, Relying Party, and Verifier.
Per {{RFC9334}}, the CA/RA is the Relying Party with respect to remote attestation. This use of the term "relying party" differs from the traditional PKIX use of the term.
This specification uses CA/RA to refer to an {{RFC9334}} Relying Party, which may or may not include an integrated Verifier.

In this document, "Certificate Signing Request (CSR)" is an umbrella term
that refers to either a PKCS#10 Certification Request {{RFC2986}} or a
CRMF certificate request message {{RFC4211}}.

The term "hardware security module (HSM)" is used generically to refer to the
combination of hardware and software designed to protect keys from unauthorized
access. Other commonly used terms include Secure Element, Trusted Platform Module, and Trusted Execution
Environment.

Unless explicitly qualified, "Attester", "Endorser", "Verifier", and "Relying Party" refer to the roles defined in {{RFC9334}}. Where the PKIX meaning of relying party is intended, this document explicitly uses "PKIX relying party". ASN.1 identifiers such as `AttestationStatement` denote the corresponding ASN.1 types.

# Conveying Attestations in CSRs {#sec-attestationAttr}

The focus of this specification is the conveyance of attestations to a CA/RA as part of a CSR.
The following subsections define formats to support this conveyance, an optional mechanism to limit support to specific attestation types at the ASN.1 level, and bindings to the PKCS#10 attribute and CRMF control mechanisms used in certificate management protocols.

The ASN.1 notation, information object classes, and constraint notation used in this section and in {{sec-asn1-module}} are specified in {{X680}}, {{X681}}, and {{X682}}, respectively.
For additional background on information object classes and constraints used in ASN.1 modules, see Sections 2.1.3 and 2.2 of {{RFC6025}}.

## AttestationStatement and AttestationBundle {#sec-attestation-bundle}

The ASN.1 `AttestationStatement` structure (as shown in {{code-AttestationStatement}}) facilitates the representation of Evidence, Endorsements,
and Attestation Results generated by an Attester, Endorser, or Verifier for processing by a Verifier or Relying Party, such as verification by a CA/RA.

* The `type` field is an OBJECT IDENTIFIER that identifies the format of the `stmt` field.
* The `stmt` field contains the attestation for processing, constrained by the `type` field. Formats that are not defined using ASN.1 MUST define an ASN.1 wrapper for use with the `AttestationStatement` structure.
For example, a CBOR-encoded format may be defined as an OCTET STRING for `AttestationStatement` purposes, where the contents of the OCTET STRING are the CBOR-encoded data.


~~~asn1
ATTESTATION-STATEMENT ::= TYPE-IDENTIFIER

AttestationStatement ::= SEQUENCE {
   type   ATTESTATION-STATEMENT.&id({AttestationStatementSet}),
   stmt   ATTESTATION-STATEMENT.&Type(
              {AttestationStatementSet}{@type})
}
~~~
{: #code-AttestationStatement title="ASN.1 Definition of AttestationStatement"}

In some cases, a CA may require CSRs to include a variety of claims, which may require the cooperation of more than one Attester.
Similarly, a CA/RA may outsource verification of claims from different Attesters to a single Verifier.
The `AttestationBundle` structure, {{code-AttestationBundle}}, facilitates the representation of one or more `AttestationStatement` structures along with an OPTIONAL collection of certificates that may be useful for certification path building and validation to verify each `AttestationStatement`. `AttestationBundle` is the structure included in a PKCS#10 attribute or CRMF control.

~~~asn1
AttestationBundle ::= SEQUENCE {
   attestations SEQUENCE SIZE (1..MAX) OF AttestationStatement,
   certs SEQUENCE SIZE (1..MAX) OF LimitedCertChoices OPTIONAL
}
~~~
{: #code-AttestationBundle title="ASN.1 Definition of AttestationBundle"}

A CA/RA's issuance policy may place additional requirements on the contents of the `attestations` sequence, such as requiring claims that are bound to the CSR's public key in a cryptographically verifiable manner. Such a binding may identify the public key directly or through a cryptographically verifiable reference, as defined by the applicable attestation format. See {{sec-considerations}} for more discussion.

The `CertificateChoices` structure defined in {{RFC6268}}, and reproduced in ASN.1 in {{code-certificate-choices}} along with `OtherCertificateFormat`, allows for carrying certificates in the default X.509 {{RFC5280}} format or in other certificate formats. Within an `AttestationBundle`, a `CertificateChoices` value MUST use only the `certificate` or `other` alternative; the `extendedCertificate`, `v1AttrCert`, and `v2AttrCert` alternatives MUST NOT be used. {{RFC6268}} marks `extendedCertificate` and `v1AttrCert` as obsolete. Although `v2AttrCert` is not obsolete, it is excluded here because an attribute certificate does not contain a subject public key that can be used to validate an `AttestationStatement`.

`OTHER-CERT-FMT` is an ASN.1 information object class. The `&id` field identifies a certificate format by its OBJECT IDENTIFIER, and the corresponding `&Type` field specifies the ASN.1 type used to carry that format. For a non-ASN.1 certificate format, an `OTHER-CERT-FMT` information object MUST specify `OCTET STRING` as its `&Type`; `otherCertFormat` then carries the format's `&id`, and `otherCert` carries the encoded certificate in that OCTET STRING. `LimitedCertChoices` applies an ASN.1 constraint that limits the available alternatives to `certificate` and `other`.

~~~asn1
   CertificateChoices ::= CHOICE {
     certificate Certificate,
     extendedCertificate [0] IMPLICIT ExtendedCertificate,
          -- Obsolete
     ...,
     [[3: v1AttrCert [1] IMPLICIT AttributeCertificateV1]],
          -- Obsolete
     [[4: v2AttrCert [2] IMPLICIT AttributeCertificateV2]],
     [[5: other      [3] IMPLICIT OtherCertificateFormat]] }

   OTHER-CERT-FMT ::= TYPE-IDENTIFIER

   OtherCertificateFormat ::= SEQUENCE {
     otherCertFormat OTHER-CERT-FMT.&id({SupportedCertFormats}),
     otherCert       OTHER-CERT-FMT.&Type(
             {SupportedCertFormats}{@otherCertFormat})}

   LimitedCertChoices ::=
      CertificateChoices
          (WITH COMPONENTS {certificate, other})
~~~
{: #code-certificate-choices title="ASN.1 Definitions of Certificate Choices"}

The `certs` field is OPTIONAL. When validation of an `AttestationStatement` requires a public key that cannot be obtained otherwise, `certs` SHOULD contain a certificate containing that public key. A certificate is not needed when the corresponding public key is already known to the Verifier or is embedded within the `AttestationStatement`. Additional certificates MAY be provided, for example, to chain the attestation key back to a trust anchor. No specific order of the certificates in `certs` should be expected because certificates contained in `certs` may be needed to validate different `AttestationStatement` instances.

This specification places no restriction on mixing certificate types within the `certs` field. For example a non-X.509 attestation signer certificate MAY chain to a trust anchor via a chain of X.509 certificates. It is up to the Attester and its Verifier to agree on supported certificate formats.

## AttestationStatementSet

~~~asn1
AttestationStatementSet ATTESTATION-STATEMENT ::= {
   ... -- None defined in this document --
}
~~~
{: #code-AttestationStatementSet title="Definition of AttestationStatementSet"}

The expression illustrated in {{code-AttestationStatementSet}} maps ASN.1 Types
for attestation statements to the OIDs
that identify them. These mappings are used to construct
or parse `AttestationStatement` objects that appear in an `AttestationBundle`. Attestation statements are typically
defined in other IETF standards, in standards produced by other standards bodies,
or as vendor proprietary formats along with corresponding OIDs that identify them.
`AttestationStatementSet` is left unconstrained in this document. However, implementers MAY
populate it with the formats that they wish to support. This document does not define, allocate, or register an OID for any attestation-statement format, nor does it establish an IANA registry for such formats. Specification authors who define an attestation-statement format are responsible for assigning its OID from an arc under their control.

An extensible `AttestationStatementSet` does not imply that an implementation supports every attestation format. A CA/RA that cannot parse, interpret, or verify an attestation statement locally MAY forward it to a trusted Verifier that supports the format. If successful verification is not available, the CA/RA MAY ignore the statement, obtain additional information, or reject the CSR, according to its issuance policy. Such a statement MUST NOT be treated as successfully verified or as satisfying an issuance policy requirement. Ignoring a statement does not remove any applicable issuance policy requirement. An unsupported statement does not, by itself, require rejection of the entire bundle or CSR.

These options apply to individual statements in an otherwise well-formed `AttestationBundle` and do not require recovery from malformed ASN.1 input. Processing, including forwarding to a Verifier, remains subject to the resource limits discussed in {{sec-resource-exhaustion}}.

## PKCS#10 Attribute and CRMF Control

The ASN.1 `ATTRIBUTE` information object class is defined in {{RFC5912}}. Both the PKCS#10 attribute and the CRMF control defined here use this class and are identified by `id-aa-attestation`.
The `id-aa` object identifier is defined in the `SecureMimeMessageV3dot1-2009` module in {{Section 5 of RFC5911}}.

~~~asn1
id-aa-attestation OBJECT IDENTIFIER ::= { id-aa 59 }

attr-attestation ATTRIBUTE ::= {
  TYPE AttestationBundle
  COUNTS MAX 1
  IDENTIFIED BY id-aa-attestation
}
~~~
{: #code-attribute-control title="Definition of the attestation attribute and control"}

For PKCS#10, `attr-attestation` MUST be carried in the `attributes` field of `CertificationRequestInfo` as defined in {{RFC2986}}.

For CRMF, `attr-attestation` MUST be carried in the `controls` field of `CertRequest`, that is, `CertReqMsg.certReq.controls`, as defined in {{Section 6 of RFC4211}}. Each control is an `AttributeTypeAndValue`: its `type` is `id-aa-attestation` and its `value` is a single `AttestationBundle` encoded directly as an ASN.1 value. In the updated CRMF ASN.1 module in {{Section 10 of RFC5912}}, this corresponds to a `SingleAttribute` with `attr-attestation` included in `RegControlSet`.

The control supplies information for processing the certificate request; it does not request inclusion of that information in the issued certificate. This specification does not define an X.509 certificate extension for `id-aa-attestation`. In CRMF, `id-aa-attestation` MUST NOT be carried in `CertTemplate.extensions` or `CertReqMsg.regInfo`. See {{sec-privacy}} for the privacy implications of publishing attestation information in certificates.

Multiple different types of `AttestationStatement`(s) may be included within a single top-level `AttestationBundle`.  Note that this document does not require the `AttestationBundle.attestations` field to contain only one `AttestationStatement` of a given type.  For example, multiple `AttestationStatement`s carrying a Conceptual Message Wrapper (CMW) as defined in {{sec-cmw}} may be included.

A `CertRequest.controls` sequence MUST contain no more than one control of type `id-aa-attestation`. The value of that control MUST contain exactly one `AttestationBundle`. Multiple attestation statements are carried within that bundle.

PKCS#10 uses the legacy structures `Attributes` and `Attribute` rather than the later-defined `SingleAttribute` and `AttributeSet` structures - all of which are defined against the ATTRIBUTE ASN.1 CLASS.  The ATTRIBUTE CLASS has a `COUNTS MAX n` clause which can be used to limit the copies of ATTRIBUTE related structures.  For the purposes of this document the `COUNTS MAX 1` clause in the `attr-attestation` is taken to mean the following:

* An Attributes structure carried within a PKCS#10 CSR MUST contain no more than one Attribute of type `id-aa-attestation`.
* An Attribute of type `id-aa-attestation` MUST contain exactly one copy of an `AttestationBundle`.

When multiple Verifiers support the same attestation-format OID, ambiguity can arise in routing attestations to the appropriate Verifier. The attestation-format specification is responsible for defining how this ambiguity is resolved, particularly for opaque (wrapper) formats. Possible approaches include defining separate OIDs for different Verifier or verification types, even when they share a format structure, or defining a wrapper with a hint that assists Verifier selection. This document does not specify a Verifier selection mechanism.

# IANA Considerations

IANA is requested to allocate an identifier for the ASN.1 module in the
"SMI Security for PKIX Module Identifier" registry and to update the existing
early allocation with decimal value 59 in the "SMI Security for S/MIME Attributes"
registry.
The `id-aa-attestation` identifier is used for both the PKCS#10 attribute and the CRMF control defined in this document.

##  Module Registration - SMI Security for PKIX Module Identifier

IANA is asked to register the following within the registry id-mod
SMI Security for PKIX Module Identifier (1.3.6.1.5.5.7.0).

-  Decimal: IANA Assigned - **Replace TBDMOD**
-  Description: id-mod-pkix-attest-2025
-  References: This Document

##  Object Identifier Update - SMI Security for S/MIME Attributes

IANA is requested to update entry 59, early-allocated as "id-aa-evidence", in the
id-aa SMI Security for S/MIME Attributes registry (1.2.840.113549.1.9.16.2).
The numeric value is unchanged. The updated entry is:

- Decimal: 59
- Description: id-aa-attestation
- References: This Document

# Security Considerations {#sec-considerations}

This document defines a structure to convey
attestations as additional information in CSRs, as well as an attribute to convey that structure in the
Certification Request message defined in {{RFC2986}} and a control to convey that structure in the
Certificate Request Message Format defined in {{RFC4211}}.
The CA/RA that receives the CSR may choose to verify the attestation(s) to determine if an issuance policy is met, or which of a suite of policies is satisfied. The CA/RA is also free to discard the additional information without processing.

A CA which accepts or requires attestation(s) should document its requirements with its Certification Practice Statement(s) {{RFC3647}} or the CA's equivalent documents.

The remainder of this section identifies security considerations that apply when the CA/RA chooses to verify the attestation as part of the evaluation of a CSR.

## Binding Attestations to the CSR's Public Key

Key attestation is one use case for the structures defined in this document. It enables a CA/RA to obtain assurance about the key pair for which a certificate is requested, including the generation, protection, permitted use, or extractability of its private key. Platform attestation may provide additional claims about the environment in which the key pair is generated, stored, or used. To provide assurance about the requested key pair, the relevant claims must be bound to the CSR's public key in a cryptographically verifiable manner, and appraisal must establish that they support the claimed properties of that key pair. Including a requester-supplied public key or its hash in a signed platform attestation does not, by itself, demonstrate that the corresponding private key was generated or is protected in the attested environment.

Regardless of the topological model, when a CA/RA relies on attestation statements to establish a property of the CSR's public key or the corresponding private key, it MUST ensure that this binding has been validated. The CA/RA may rely on a trusted Verifier to perform this validation but remains responsible for ensuring that it has been performed. The binding may identify the public key directly or through a cryptographically verifiable reference, as defined by the applicable attestation format.

When Evidence is used to establish such a key property, validation includes establishing that the claims refer to the requested key pair and support the properties on which the CA/RA relies. This appraisal may be performed by a CA/RA acting as a Verifier or by an external trusted Verifier. When Attestation Results are used for this purpose, the CA/RA MUST authenticate the results and establish that they apply to the CSR's public key and confirm the required properties based on a binding validated by the trusted Verifier. These requirements apply whether Evidence or Attestation Results are carried in the CSR or obtained during its processing. For the code-signing use case described in {{intro}}, the CA/RA therefore needs assurance that the claims of HSM generation and protection apply to the key pair for which the certificate is requested.

If no validated binding is available, the CA/RA MUST NOT treat attestation statements as establishing properties of the CSR's public key or the corresponding private key. The CA/RA's issuance policy determines whether to reject the CSR, obtain additional evidence, or issue a certificate based on other acceptable information. The absence of a validated binding does not, by itself, require rejection under this specification. However, an issuance policy that requires attested properties of the requested key cannot be satisfied by attestation statements that lack such validated binding.

Multiple attestation statements from multiple sources, as envisioned in {{RFC9334}}, can introduce additional complications, as shown in the following example.

For example, a CA may have an issuance policy that requires key generation in an HSM on a company-owned platform in a known good state.
The CSR might contain three AttestationStatements originated by three different Attesters:

1. that a key pair was generated in an HSM;
2. that a particular platform is company-owned; and
3. that a particular platform was in a known good state (e.g., up to date on patches, etc.).

While each of these attestations may be independently correct, the CA/RA is responsible for confirming the attestations apply in concert to the public key in the CSR. That is, the CA/RA must analyze the attestations to ensure that:

1. the attestation of HSM generation by AttestationStatement 1 applies to the public key in the CSR;
2. the attestation of company ownership by AttestationStatement 2 applies to the platform that contains the HSM; and
3. the attestation that a platform was in a known good state by AttestationStatement 3 applies to the platform that contains the HSM.

## Freshness

To avoid replay attacks, the CA/RA may choose to ignore attestation statements that are stale, or whose freshness cannot be determined. Mechanisms to address freshness and their application to the RATS topological models are discussed in {{RFC9334}}. Other mechanisms for determining freshness may be used as the CA/RA deems appropriate. When CSRs are embedded within certificate management protocols such as Certificate Management Protocol (CMP) {{RFC9810}}, Enrollment over Secure Transport (EST) {{RFC7030}}, and Certificate Management over CMS (CMC) {{RFC10002}}, these protocols can supply an Attester with a nonce, for example. Further details are specified in {{I-D.ietf-lamps-attestation-freshness}}.

## Resource Exhaustion {#sec-resource-exhaustion}

CSRs are untrusted input to a CA/RA, and processing attestation bundles may consume substantial resources through parsing, cryptographic verification, certification path building and validation, and requests to external Verifiers or other services. An attacker can exploit these costs to cause resource exhaustion, even with a syntactically valid bundle.

Implementations should expose configurable limits on the total bundle size, the number, type and size of attestation statements and certificates, parsing depth, and the computational effort spent processing a request. These limits should also bound certification path building, as well as the number, duration, and concurrency of external requests. Implementations should enforce limits as early as practicable. When a limit is exceeded, implementations should stop the affected processing and release resources allocated to it. An attestation statement whose verification has not completed successfully MUST NOT be treated as successfully verified.

Omitting these limits can allow a single request to consume resources needed to process other requests. Separate limits may be unnecessary where equivalent bounds are enforced by another component and cover the same processing costs. Limits enforced only on incoming message size do not necessarily bound cryptographic processing, certification path building, or requests to external services.

## Additional Security Considerations

In addition to the security considerations listed here, implementers should be familiar with the security considerations of the specifications on which this specification depends: PKCS#10 {{RFC2986}}, CRMF {{RFC4211}}, as well as general security concepts relating to remote attestation. Many of these concepts are discussed in Sections 6, 7, 10, 11, and 12 of {{RFC9334}}. Implementers should also be aware of any security considerations relating to the specific attestation formats being carried within the CSR.

# Privacy Considerations {#sec-privacy}

Attestation statements and accompanying certificates can disclose information about a device, its hardware and software environment, and its owner or users. Such statements may contain Evidence, Endorsements, or Attestation Results. Implementers should provide mechanisms that allow Attesters to control the amount of information disclosed to a particular CA, enabling operators and users to make informed decisions about what information to share. Examples of potentially sensitive information include hardware identifiers, software versions, patch levels, and device ownership details. This information may be disclosed during enrollment even if none of the attestation data is included in the issued certificate.

Attestation formats may use stable device-identifying public keys, certificates, device IDs, or other identifiers. These values can enable a CA/RA or Verifier to link multiple CSRs to the same device even when the CSR public key, subject name, or enrollment account changes. Such linkability can affect privacy even when the individual attested claims are not otherwise sensitive.

A CA/RA that forwards attestation statements or accompanying certificates to an external Verifier discloses this information to another party. That party may also be able to correlate requests across enrollments or across CAs. The privacy assessment of a deployment therefore needs to cover the entire enrollment and attestation verification path, including third-party processing, retention, and logging.

Certificate requesters, CAs/RAs, and Verifiers should minimize the claims contained in attestation statements and the accompanying certificates they disclose, process, and constrain to those needed for the applicable issuance policy in order to prevent over-disclosure to the public. Where supported by the attestation technology and compatible with that policy, deployments should use mechanisms that reduce device linkability, such as privacy-preserving attestation procedures to prevent multiple requests being linked back to the same attester. Such mechanisms do not eliminate correlation through other disclosed information. Enrollment protocols and communication with external Verifiers should provide confidentiality protection and authenticate recipients. Transport confidentiality protects against observers but does not prevent correlation by the recipients themselves. Access to stored attestation statements and accompanying certificates, including copies in logs, should be restricted, and retention should be limited to the period needed for issuance and applicable audit requirements.

Attestation statements are intended as additional information in the issuance process. It is NOT RECOMMENDED for a CA to copy attestation statements into the published certificate as this can over-disclose sensitive details of the attester to the public. CAs that choose to republish attestation statements or claims contained in them in certificates should be guided by certificate policies that list explicitly which claims are safe to publish, and omit any other information under the assumption that it is sensitive or identifying.

Further discussion of remote attestation privacy risks and mitigations is provided in {{Section 11 of RFC9334}}. Operators should also take into account the privacy considerations of the specific attestation formats they use.

--- back

# Examples

Examples and sample data will be collected in the "CSR Attestation Sample Data" GitHub repository {{SampleData}}.

# ASN.1 Module {#sec-asn1-module}

~~~asn1
{::include CSR-ATTESTATION-2026.asn}
~~~

# Conveying a Conceptual Message Wrapper {#sec-cmw}

This appendix is informative. It illustrates how a Conceptual Message
Wrapper (CMW) {{RFC9999}} can be conveyed using the structures defined in
this document.

{{Section 4.4 of RFC9999}} defines the `id-pe-cmw` object identifier and the
`CMW` ASN.1 type for carrying a CMW in PKIX structures, and refers to this
document for its use in CSRs. A CMW can be conveyed in an `AttestationBundle`
as an `AttestationStatement` whose `type` is `id-pe-cmw` and whose `stmt` is a
`CMW` value. An implementation that supports this can include the following
information object in its `AttestationStatementSet`:

~~~asn1
-- id-pe-cmw and CMW are imported from CMWExtn [RFC9999]
attest-cmw ATTESTATION-STATEMENT ::= { CMW IDENTIFIED BY id-pe-cmw }
~~~
{: #code-cmw-statement title="Example ASN.1 Definition of a CMW Attestation Statement"}

A single CMW can carry several conceptual messages by using the collection
form defined in {{Section 3.3 of RFC9999}}. Alternatively, an
`AttestationBundle` can contain several `AttestationStatement`s of this type carrying multiple CMWs.

{{RFC9999}} also permits the `id-pe-cmw` extension to appear in CSRs. However,
a CMW placed in the extensions of the requested certificate (for example,
`CertTemplate.extensions` in CRMF) is a request to include it in the issued
certificate. A requester that wants a CMW appraised during issuance, rather
than published, would instead carry it in an `AttestationBundle` as
described above (see {{sec-privacy}}).

# Acknowledgments

This specification is the work of a design team created by the chairs of the
LAMPS working group.
We would like to specifically thank Mike StJohns for writing initial
version of this document and for his substantial work on the final version.
The following persons, in no specific order,
contributed to the work directly, participated in design team meetings, or provided review of the document.

Richard Kettlewell, Chris Trufan, Bruno Couillard,
Jean-Pierre Fiset, Sander Temme, Jethro Beekman, Zsolt Rózsahegyi, Ferenc
Pető, Mike Agrenius Kushner, Tomas Gustavsson, Dieter Bong, Christopher Meyer, Carl Wallace, Michael Richardson, Tomofumi Okubo, Olivier
Couillard, John Gray, Eric Amador, Giri Mandyam, Darren Johnson, Herman Slatman, Tiru Reddy, James Hagborg, A.J. Stein, John Kemp, Daniel Migault and Russ Housley.

Additionally, we would like to thank Andreas Kretschmer, Hendrik Brockhaus,
David von Oheimb, Corey Bonnell, and Thomas Fossati for their feedback based on implementation
experience.

Close to the end of the specification development process, the working group chairs, Russ Housley and Tim Hollebeek, reached out to Steve Hanna, Tim Polk, and Carl Wallace to help improve the document and resolve contentious issues. Their contributions substantially impacted the final outcome of the document.

We thank Ketan Talaulikar for his detailed review during IESG evaluation, and Meral Shirazipour, Shivan Kaul Sahib, and Sean Turner for their Last Call reviews on behalf of Gen-ART, SECDIR, and ARTART, respectively.

Finally, we would like to thank Deb Cooley, Mike Bishop and Éric Vyncke for their reviews of the document as part of the IESG evaluation process.
