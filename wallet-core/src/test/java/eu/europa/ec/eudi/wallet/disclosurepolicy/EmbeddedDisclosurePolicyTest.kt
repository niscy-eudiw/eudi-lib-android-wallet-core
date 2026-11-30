/*
 * Copyright (c) 2026 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package eu.europa.ec.eudi.wallet.disclosurepolicy

import eu.europa.ec.eudi.iso18013.transfer.response.RequestProcessor.ProcessedRequest
import eu.europa.ec.eudi.openid4vci.CredentialConfigurationIdentifier
import eu.europa.ec.eudi.openid4vci.CredentialIssuerId
import eu.europa.ec.eudi.openid4vci.CredentialIssuerMetadata
import eu.europa.ec.eudi.openid4vci.CredentialMetadata
import eu.europa.ec.eudi.openid4vci.CredentialOffer
import eu.europa.ec.eudi.openid4vci.SdJwtVcCredential
import eu.europa.ec.eudi.iso18013.transfer.response.ResponseResult
import eu.europa.ec.eudi.iso18013.transfer.response.WrpRegistrationInfo
import eu.europa.ec.eudi.wallet.disclosurepolicy.DisclosurePolicyResult.CannotEvaluate
import eu.europa.ec.eudi.wallet.disclosurepolicy.DisclosurePolicyResult.CannotEvaluate.Reason
import eu.europa.ec.eudi.wallet.disclosurepolicy.DisclosurePolicyResult.NoPolicy
import eu.europa.ec.eudi.wallet.disclosurepolicy.DisclosurePolicyResult.NotSatisfied
import eu.europa.ec.eudi.wallet.disclosurepolicy.DisclosurePolicyResult.Satisfied
import eu.europa.ec.eudi.wallet.document.Document
import eu.europa.ec.eudi.wallet.document.format.DocumentFormat
import eu.europa.ec.eudi.wallet.document.format.MsoMdocFormat
import eu.europa.ec.eudi.wallet.document.format.SdJwtVcFormat
import eu.europa.ec.eudi.wallet.document.metadata.IssuerMetadata
import eu.europa.ec.eudi.wallet.issue.openid4vci.Offer
import eu.europa.ec.eudi.wallet.issue.openid4vci.transformations.extractIssuerMetadata
import eu.europa.ec.eudi.wallet.registration.Intermediary
import eu.europa.ec.eudi.wallet.registration.RegistrationCertificate
import eu.europa.ec.eudi.wallet.registration.RegistrationCertificateResult
import eu.europa.ec.eudi.wallet.registration.RegistrationFailureReason
import eu.europa.ec.eudi.wallet.registration.RegistrationIdentifier
import io.mockk.every
import io.mockk.mockk
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Test
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.fromJavaX509Certificates
import org.multipaz.presentment.CredentialSelection
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.RequestedClaim
import org.multipaz.request.Requester
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.trustmanagement.TrustMetadata
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Date

class EmbeddedDisclosurePolicyTest {

    @Test
    fun `a document without a policy has no restriction`() {
        assertEquals(NoPolicy, evaluateDocument(null, RELYING_PARTY, null))
    }

    @Test
    fun `a none policy sets no restriction`() {
        assertEquals(NoPolicy, evaluate("""{"policy_uri": "$POLICY_URI", "policy": "none"}"""))
    }

    @Test
    fun `a policy that is not a JSON object is malformed`() {
        val result = evaluateDocument(JsonPrimitive(POLICY_URI), RELYING_PARTY, null)

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `a policy without a policy uri is malformed`() {
        val result = evaluate("""{"policy": "none"}""")

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `a policy string other than none is malformed`() {
        val result = evaluate("""{"policy_uri": "$POLICY_URI", "policy": "all"}""")

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `a rule with more than one member is malformed`() {
        val result = evaluate(
            """
            {
              "policy_uri": "$POLICY_URI",
              "policy": {
                "authorized_rp_ids": ["LEIXG-1, Service 1"],
                "authorized_cert_subject_DNs": ["CN=Registrar, C=EU"]
              }
            }
            """
        )

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `an unknown rule makes the policy malformed`() {
        val result = evaluate("""{"policy_uri": "$POLICY_URI", "policy": {"authorized_purposes": []}}""")

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `a certificate of the registration signer chain satisfies the policy`() {
        assertEquals(Satisfied, evaluateWithSignerChain(authorizedCertificateSubjects(INTERMEDIATE_CA)))
    }

    @Test
    fun `certificate subjects are compared regardless of case, spacing and reversed attribute order`() {
        val result = evaluateWithSignerChain(authorizedCertificateSubjects("c=nl,  o=ministerie bzk, cn=registrar ca"))

        assertEquals(Satisfied, result)
    }

    @Test
    fun `a registration signer chain without an authorized subject does not satisfy the policy`() {
        val result = evaluateWithSignerChain(authorizedCertificateSubjects("CN=Other Registrar CA, O=Other, C=BE"))

        assertEquals(NotSatisfied::class, result::class)
    }

    @Test
    fun `certificate subjects cannot be checked without a verified registration certificate`() {
        val result = evaluateDocument(policyJson(authorizedCertificateSubjects(ROOT_CA)), RELYING_PARTY, null)

        assertEquals(Reason.REGISTRATION_CERTIFICATE_NOT_VERIFIED, (result as CannotEvaluate).reason)
    }

    @Test
    fun `certificate subjects cannot be checked without the registration signer chain`() {
        val result = evaluateDocument(
            policyJson(authorizedCertificateSubjects(ROOT_CA)),
            RELYING_PARTY,
            RegistrationCertificateResult.Verified(registration("LEIXG-1")),
        )

        assertEquals(Reason.REGISTRATION_CERTIFICATE_NOT_VERIFIED, (result as CannotEvaluate).reason)
    }

    @Test
    fun `a certificate subject without attribute types makes the policy malformed`() {
        val result = evaluateWithSignerChain(
            authorizedCertificateSubjects("Autoriteit Uitgifte Registratiecertificaten, Ministerie BZK, NTRNL-12345678, NL")
        )

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `the registration signer chain in the request is used`() {
        val document = documentWithPolicy(authorizedCertificateSubjects(INTERMEDIATE_CA))

        val result = document.evaluateDisclosurePolicy(
            request(
                listOf(certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1")),
                registration = RegistrationCertificateResult.Verified(
                    registration("LEIXG-1"),
                    signerChain = registrationSignerChain,
                ),
            ),
            claims = emptyList(),
        ).documentResult

        assertEquals(Satisfied, result)
    }

    @Test
    fun `other extensions are ignored`() {
        val result = evaluate(
            """{"policy_uri": "$POLICY_URI", "policy": "none", "extensions": {"other_extension": {"any": 1}}}"""
        )

        assertEquals(NoPolicy, result)
    }

    @Test
    fun `a claim policy can allow a claim that the policy of the document does not allow`() {
        val evaluation = evaluateClaims(
            withClaimPolicies(DOCUMENT_RESTRICTED, """"$PID_NAMESPACE, family_name": "none""""),
            FAMILY_NAME, PORTRAIT,
        )

        assertEquals(NotSatisfied::class, evaluation.documentResult::class)
        assertEquals(NoPolicy, evaluation.claimResults[FAMILY_NAME])
        assertEquals(evaluation.documentResult, evaluation.claimResults[PORTRAIT])
    }

    @Test
    fun `a claim policy can restrict a claim that the policy of the document allows`() {
        val evaluation = evaluateClaims(
            withClaimPolicies("\"none\"", """"$PID_NAMESPACE, portrait": {"authorized_rp_ids": ["LEIXG-2, Service 1"]}"""),
            FAMILY_NAME, PORTRAIT,
        )

        assertEquals(NotSatisfied(POLICY_URI), evaluation.documentResult)
        assertEquals(NoPolicy, evaluation.claimResults[FAMILY_NAME])
        assertEquals(NotSatisfied(POLICY_URI), evaluation.claimResults[PORTRAIT])
    }

    @Test
    fun `the result of the document is the least favourable result of its claims`() {
        val evaluation = evaluateClaims(
            withClaimPolicies(DOCUMENT_RESTRICTED, """"$PID_NAMESPACE, family_name": "none""""),
            FAMILY_NAME,
        )

        assertEquals(NoPolicy, evaluation.documentResult)
    }

    @Test
    fun `a claim policy of a claim inside a requested claim applies to it`() {
        val address = jsonClaim("address")
        val evaluation = evaluateClaims(
            withClaimPolicies("\"none\"", """"$PID_VCT, address.street_address": {"authorized_rp_ids": ["LEIXG-2, Service 1"]}"""),
            address, GIVEN_NAME,
            vct = PID_VCT,
        )

        assertEquals(NotSatisfied(POLICY_URI), evaluation.claimResults[address])
        assertEquals(NoPolicy, evaluation.claimResults[GIVEN_NAME])
        assertEquals(NotSatisfied(POLICY_URI), evaluation.documentResult)
    }

    @Test
    fun `array elements of a claim path are skipped`() {
        val anyAddress = jsonClaim(JsonPrimitive("addresses"), JsonNull, JsonPrimitive("street"))
        val firstAddress = jsonClaim(JsonPrimitive("addresses"), JsonPrimitive(0), JsonPrimitive("street"))
        val evaluation = evaluateClaims(
            withClaimPolicies("\"none\"", """"$PID_VCT, addresses.street": {"authorized_rp_ids": ["LEIXG-2, Service 1"]}"""),
            anyAddress, firstAddress,
            vct = PID_VCT,
        )

        assertEquals(NotSatisfied(POLICY_URI), evaluation.claimResults[anyAddress])
        assertEquals(NotSatisfied(POLICY_URI), evaluation.claimResults[firstAddress])
    }

    @Test
    fun `a certificate after the signed part of the registration signer chain is not used`() {
        // A self-signed certificate named like the authorized CA, appended after the genuine chain.
        val impostorKey = ecKeyPair()
        val impostor = issuedCertificate(HEALTH_REGISTRAR_CA, impostorKey, HEALTH_REGISTRAR_CA, impostorKey)
        val result = evaluateDocument(
            policyJson(authorizedCertificateSubjects(HEALTH_REGISTRAR_CA)),
            RELYING_PARTY,
            RegistrationCertificateResult.Verified(registration("LEIXG-1"), signerChain = registrationSignerChain + impostor),
        )

        assertEquals(NotSatisfied::class, result::class)
    }

    @Test
    fun `a certificate that carries the key of a certificate of the chain but another issuer is not used`() {
        // A certificate with the subject and the genuine public key of the intermediate CA, but the
        // issuer of the authorized CA, signed with another key.
        val (signer, intermediate) = registrationSignerChain
        val forged = issuedCertificate(INTERMEDIATE_CA, intermediate.publicKey, HEALTH_REGISTRAR_CA, ecKeyPair().private)

        listOf(listOf(signer, forged), listOf(signer, intermediate, forged)).forEach { chain ->
            val result = evaluateDocument(
                policyJson(authorizedCertificateSubjects(HEALTH_REGISTRAR_CA)),
                RELYING_PARTY,
                RegistrationCertificateResult.Verified(registration("LEIXG-1"), signerChain = chain),
            )

            assertEquals(NotSatisfied::class, result::class)
        }
    }

    @Test
    fun `the subject of the signer of the registration certificate satisfies the policy`() {
        assertEquals(Satisfied, evaluateWithSignerChain(authorizedCertificateSubjects(REGISTRAR_SIGNER)))
    }

    @Test
    fun `a certificate subject beyond the issuer of the signer is not compared`() {
        assertEquals(NotSatisfied::class, evaluateWithSignerChain(authorizedCertificateSubjects(ROOT_CA))::class)
    }

    @Test
    fun `the registration certificate of a relying party that is not authenticated is not used`() {
        val registration = RegistrationCertificateResult.Verified(registration("LEIXG-1"), signerChain = registrationSignerChain)

        listOf(authorizedRelyingParties("LEIXG-1, Service 1"), authorizedCertificateSubjects(ROOT_CA)).forEach { policy ->
            val result = evaluateDisclosurePolicy(
                policyJson(policy),
                relyingPartyIdentifier = null,
                verifiedRegistration = registration,
                relyingPartyAuthenticated = false,
                claims = emptyList(),
            ).documentResult

            assertEquals(Reason.RELYING_PARTY_NOT_IDENTIFIED, (result as CannotEvaluate).reason)
        }
    }

    @Test
    fun `the registration certificate in a request from an untrusted relying party is not used`() {
        val document = documentWithPolicy(authorizedRelyingParties("LEIXG-1, Service 1"))

        val result = document.evaluateDisclosurePolicy(
            request(
                listOf(certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1")),
                trusted = false,
                registration = RegistrationCertificateResult.Verified(registration("LEIXG-1")),
            ),
            claims = emptyList(),
        ).documentResult

        assertEquals(Reason.RELYING_PARTY_NOT_IDENTIFIED, (result as CannotEvaluate).reason)
    }

    @Test
    fun `the type of the identifier is compared`() {
        val result = evaluateDocument(
            policyJson(authorizedRelyingParties("ORGID=VATGR-1, O=Shop SA, C=GR")),
            SubjectIdentifier(BCStyle.SERIALNUMBER, "VATGR-1"),
            null,
        )

        assertEquals(NotSatisfied::class, result::class)
    }

    @Test
    fun `an access certificate subject does not match when an intermediary presents the request`() {
        val result = evaluateDocument(
            policyJson(authorizedRelyingParties("ORGID=LEIXG-9, O=Example Platform SA, C=GR")),
            SubjectIdentifier(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-9"),
            RegistrationCertificateResult.Verified(registration("LEIXG-1").copy(intermediary = Intermediary(identifier = "LEIXG-9"))),
        )

        assertEquals(NotSatisfied::class, result::class)
    }

    @Test
    fun `a distinguished name that does not parse makes the policy malformed`() {
        val result = evaluate(
            authorizedRelyingParties("CN=Example Platform,O=Example Platform,orgIdentifier=LEIXG-PLATFORM,C=DE"),
            registration = registration("LEIXG-1"),
        )

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `GN is not an attribute name of a policy`() {
        val result = evaluate(authorizedRelyingParties("CN=Jo Doe, GN=Jo, SN=TINGR-123, C=GR"))

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `a service identifier may contain an equals sign`() {
        assertEquals(Satisfied, evaluate(authorizedRelyingParties("LEIXG-1, Payments=EU"), registration = registration("LEIXG-1")))
    }

    @Test
    fun `a blank policy uri makes the policy malformed`() {
        val result = evaluate("""{"policy_uri": " ", "policy": "none"}""")

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `a policy published as null cannot be evaluated`() {
        val document = documentIssuedWith("""{"embedded_disclosure_policy": null}""")

        val result = document.evaluateDisclosurePolicy(request(emptyList()), claims = emptyList()).documentResult

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `a document issued without a policy has no restriction`() {
        val document = documentIssuedWith("""{}""")

        val result = document.evaluateDisclosurePolicy(request(emptyList()), claims = emptyList()).documentResult

        assertEquals(NoPolicy, result)
    }

    @Test
    fun `a claim policy of another namespace does not apply`() {
        val evaluation = evaluateClaims(
            withClaimPolicies(DOCUMENT_RESTRICTED, """"org.iso.18013.5.1, family_name": "none""""),
            FAMILY_NAME,
        )

        assertEquals(evaluation.documentResult, evaluation.claimResults[FAMILY_NAME])
    }

    @Test
    fun `a claim policy of a claim applies to the claims nested in it`() {
        val evaluation = evaluateClaims(
            withClaimPolicies("\"none\"", """"$PID_VCT, address": {"authorized_rp_ids": ["LEIXG-2, Service 1"]}"""),
            STREET_ADDRESS, GIVEN_NAME,
            vct = PID_VCT,
        )

        assertEquals(NotSatisfied(POLICY_URI), evaluation.claimResults[STREET_ADDRESS])
        assertEquals(NoPolicy, evaluation.claimResults[GIVEN_NAME])
    }

    @Test
    fun `the claim policy with the longest matching attribute identifier applies`() {
        val evaluation = evaluateClaims(
            withClaimPolicies(
                DOCUMENT_RESTRICTED,
                """"$PID_VCT, address": "none"""",
                """"$PID_VCT, address.street_address": {"authorized_rp_ids": ["LEIXG-2, Service 1"]}""",
            ),
            STREET_ADDRESS, LOCALITY,
            vct = PID_VCT,
        )

        assertEquals(NotSatisfied(POLICY_URI), evaluation.claimResults[STREET_ADDRESS])
        assertEquals(NoPolicy, evaluation.claimResults[LOCALITY])
    }

    @Test
    fun `a claim policy applies only to the exact vct of the document`() {
        val evaluation = evaluateClaims(
            withClaimPolicies(DOCUMENT_RESTRICTED, """"$PID_VCT, address": "none""""),
            STREET_ADDRESS,
            vct = "urn:eudi:pid:de:1",
        )

        assertEquals(evaluation.documentResult, evaluation.claimResults[STREET_ADDRESS])
    }

    @Test
    fun `a claim policy without a scope makes the policy malformed`() {
        val evaluation = evaluateClaims(withClaimPolicies("\"none\"", """"portrait": "none""""), PORTRAIT)

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), evaluation.documentResult)
        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), evaluation.claimResults[PORTRAIT])
    }

    @Test
    fun `a claim policy that is not a policy makes the policy malformed`() {
        val evaluation = evaluateClaims(
            withClaimPolicies("\"none\"", """"$PID_NAMESPACE, portrait": {"$PID_NAMESPACE, authorized_rp_ids": []}"""),
            PORTRAIT,
        )

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), evaluation.documentResult)
    }

    @Test
    fun `two claim policies for the same claim make the policy malformed`() {
        val evaluation = evaluateClaims(
            withClaimPolicies("\"none\"", """"$PID_NAMESPACE, portrait": "none"""", """"$PID_NAMESPACE,portrait": "none""""),
            PORTRAIT,
        )

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), evaluation.documentResult)
    }

    @Test
    fun `every claim of a document without a policy has no restriction`() {
        val evaluation = evaluateDisclosurePolicy(null, RELYING_PARTY, null, relyingPartyAuthenticated = true, claims = listOf(FAMILY_NAME))

        assertEquals(mapOf<RequestedClaim, DisclosurePolicyResult>(FAMILY_NAME to NoPolicy), evaluation.claimResults)
    }

    @Test
    fun `the vct of an SD-JWT VC document is used for its claims`() {
        val document = documentWithPolicy(
            withClaimPolicies(DOCUMENT_RESTRICTED, """"$PID_VCT, address": "none""""),
            format = SdJwtVcFormat(PID_VCT),
        )

        val evaluation = document.evaluateDisclosurePolicy(
            request(listOf(certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1"))),
            claims = listOf(STREET_ADDRESS),
        )

        assertEquals(NoPolicy, evaluation.claimResults[STREET_ADDRESS])
    }

    @Test
    fun `a policy published by the issuer is stored with the document and evaluated for a request`() {
        val document = documentIssuedWith(
            """
            {
              "embedded_disclosure_policy": {
                "policy_uri": "$POLICY_URI",
                "policy": { "authorized_rp_ids": ["LEIXG-2, Service 1"] },
                "extensions": { "specific_attribute_policies": { "$PID_VCT, address": "none" } }
              }
            }
            """
        )

        // Presentation: a verified relying party that the policy of the document does not list.
        val evaluation = document.evaluateDisclosurePolicy(
            request(
                listOf(certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1")),
                registration = RegistrationCertificateResult.Verified(registration("LEIXG-1")),
            ),
            claims = listOf(GIVEN_NAME, STREET_ADDRESS),
        )

        assertEquals(NotSatisfied(POLICY_URI), evaluation.documentResult)
        assertEquals(NotSatisfied(POLICY_URI), evaluation.claimResults[GIVEN_NAME])
        assertEquals(NoPolicy, evaluation.claimResults[STREET_ADDRESS])
    }

    @Test
    fun `a registered relying party in the verified registration certificate satisfies the policy`() {
        val result = evaluate(authorizedRelyingParties("LEIXG-1, Service 1"), registration = registration("LEIXG-1"))

        assertEquals(Satisfied, result)
    }

    @Test
    fun `the service identifier is not compared`() {
        val result = evaluate(authorizedRelyingParties("LEIXG-1, Other service"), registration = registration("LEIXG-1"))

        assertEquals(Satisfied, result)
    }

    @Test
    fun `a relying party that matches no entry does not satisfy the policy`() {
        val result = evaluate(
            authorizedRelyingParties("LEIXG-2, Service 1", "ORGID=LEIXG-3"),
            identifier = "LEIXG-1",
            registration = registration("LEIXG-1"),
        )

        assertEquals(NotSatisfied(POLICY_URI), result)
    }

    @Test
    fun `an intermediary is not the registered relying party`() {
        val registration = registration("LEIXG-1").copy(intermediary = Intermediary(identifier = "LEIXG-9"))

        assertEquals(
            NotSatisfied::class,
            evaluate(authorizedRelyingParties("LEIXG-9, Service 1"), "LEIXG-9", registration)::class,
        )
        assertEquals(Satisfied, evaluate(authorizedRelyingParties("LEIXG-1, Service 1"), "LEIXG-9", registration))
    }

    @Test
    fun `entries are trimmed and empty or duplicate entries are ignored`() {
        val policy = authorizedRelyingParties(" LEIXG-1 ,  Service 1 ", "", "LEIXG-1, Service 1")

        assertEquals(
            listOf(AuthorizedRelyingParty.WrpService("LEIXG-1", "Service 1")),
            (EmbeddedDisclosurePolicy.fromJson(policyJson(policy))?.type
                as EmbeddedDisclosurePolicy.PolicyType.AuthorizedRelyingParties).relyingParties,
        )
    }

    @Test
    fun `an entry without a service identifier makes the policy malformed`() {
        val result = evaluate(authorizedRelyingParties("LEIXG-1"), registration = registration("LEIXG-1"))

        assertEquals(CannotEvaluate(Reason.MALFORMED_POLICY), result)
    }

    @Test
    fun `registered relying parties cannot be checked without a verified registration certificate`() {
        val document = documentWithPolicy(authorizedRelyingParties("LEIXG-1, Service 1"))

        val result = document.evaluateDisclosurePolicy(
            request(
                listOf(certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1")),
                registration = RegistrationCertificateResult.Failed(
                    reason = RegistrationFailureReason.EXPIRED,
                    registration = registration("LEIXG-1"),
                ),
            ),
            claims = emptyList(),
        ).documentResult

        assertEquals(Reason.REGISTRATION_CERTIFICATE_NOT_VERIFIED, (result as CannotEvaluate).reason)
    }

    @Test
    fun `a matching subject is enough without a registration certificate`() {
        val policy = authorizedRelyingParties("LEIXG-2, Service 1", "ORGID=LEIXG-1, O=Shop SA, C=GR")

        assertEquals(Satisfied, evaluate(policy, identifier = "LEIXG-1", registration = null))
    }

    @Test
    fun `a subject without an identifier matches no relying party`() {
        val result = evaluate(authorizedRelyingParties("CN=Shop, O=Shop SA, C=GR"))

        assertEquals(NotSatisfied::class, result::class)
    }

    @Test
    fun `a subject with two serial numbers matches no relying party`() {
        // OpenSSL prints the surname as SN, which a policy reads as the serial number.
        val result = evaluate(
            authorizedRelyingParties("CN=Jo Doe, SN=Doe, givenName=Jo, serialNumber=TINGR-123, C=GR"),
            identifier = "TINGR-123",
        )

        assertEquals(NotSatisfied::class, result::class)
    }

    @Test
    fun `SN in a policy is the serial number of a natural person`() {
        val document = documentWithPolicy(
            authorizedRelyingParties("CN=Jo Doe, givenName=Jo, surname=Doe, SN=TINGR-123, C=GR")
        )

        val result = document.evaluateDisclosurePolicy(
            request(listOf(certificate(BCStyle.SERIALNUMBER, "TINGR-123"))),
            claims = emptyList(),
        ).documentResult

        assertEquals(Satisfied, result)
    }

    @Test
    fun `an untrusted access certificate does not identify the relying party`() {
        val document = documentWithPolicy(authorizedRelyingParties("ORGID=LEIXG-1"))

        val result = document.evaluateDisclosurePolicy(
            request(listOf(certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1")), trusted = false),
            claims = emptyList(),
        ).documentResult

        assertEquals(Reason.RELYING_PARTY_NOT_IDENTIFIED, (result as CannotEvaluate).reason)
    }

    @Test
    fun `several requester identities do not identify the relying party`() {
        val document = documentWithPolicy(authorizedRelyingParties("ORGID=LEIXG-1"))

        val result = document.evaluateDisclosurePolicy(
            request(
                listOf(
                    certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1"),
                    certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-2"),
                )
            ),
            claims = emptyList(),
        ).documentResult

        assertEquals(Reason.RELYING_PARTY_NOT_IDENTIFIED, (result as CannotEvaluate).reason)
    }

    @Test
    fun `a verified registration certificate in the request satisfies the policy`() {
        val document = documentWithPolicy(authorizedRelyingParties("LEIXG-1, Service 1"))

        val result = document.evaluateDisclosurePolicy(
            request(
                listOf(certificate(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1")),
                registration = RegistrationCertificateResult.Verified(registration("LEIXG-1")),
            ),
            claims = emptyList(),
        ).documentResult

        assertEquals(Satisfied, result)
    }
}

private const val POLICY_URI = "https://issuer.example.com/edp/v1"

private fun authorizedRelyingParties(vararg entries: String): String =
    """
    {
      "policy_uri": "$POLICY_URI",
      "policy": {"authorized_rp_ids": [${entries.joinToString { "\"$it\"" }}]}
    }
    """

/**
 * An SD-JWT VC document issued from a credential configuration whose members that openid4vci-kt does
 * not interpret are [customParameters]: its issuer metadata is extracted, stored as JSON and read
 * back, as when the document is loaded.
 */
private fun documentIssuedWith(customParameters: String): Document {
    val configuration = SdJwtVcCredential(
        credentialMetadata = CredentialMetadata(display = emptyList()),
        type = PID_VCT,
        customParameters = Json.parseToJsonElement(customParameters).jsonObject,
    )
    val issued = Offer.OfferedDocument(
        offer = offer(),
        configurationIdentifier = CredentialConfigurationIdentifier("pid"),
        configuration = configuration,
    ).extractIssuerMetadata()
    val reloaded = IssuerMetadata.fromJson(issued.toJson()).getOrThrow()
    return mockk {
        every { issuerMetadata } returns reloaded
        every { format } returns SdJwtVcFormat(PID_VCT)
    }
}

private fun registration(wrpIdentifier: String): RegistrationCertificate =
    RegistrationCertificate(identifiers = listOf(RegistrationIdentifier(wrpIdentifier)))

private fun policyJson(policy: String): JsonObject = Json.parseToJsonElement(policy).jsonObject

/** The identifier in the trusted access certificate of the relying party in the tests. */
private val RELYING_PARTY = SubjectIdentifier(BCStyle.ORGANIZATION_IDENTIFIER, "LEIXG-1")

/** Evaluates [policy] for a relying party whose access certificate has the organization identifier [identifier]. */
private fun evaluate(
    policy: String,
    identifier: String? = "LEIXG-1",
    registration: RegistrationCertificate? = null,
): DisclosurePolicyResult =
    evaluateDocument(
        policyJson(policy),
        identifier?.let { SubjectIdentifier(BCStyle.ORGANIZATION_IDENTIFIER, it) },
        registration?.let { RegistrationCertificateResult.Verified(it) },
    )

/** Evaluates a policy for an authenticated relying party, without claims. */
private fun evaluateDocument(
    policyJson: JsonElement?,
    relyingPartyIdentifier: SubjectIdentifier?,
    verifiedRegistration: RegistrationCertificateResult.Verified?,
): DisclosurePolicyResult =
    evaluateDisclosurePolicy(
        policyJson,
        relyingPartyIdentifier,
        verifiedRegistration,
        relyingPartyAuthenticated = true,
        claims = emptyList(),
    ).documentResult

private const val ROOT_CA = "CN=Registrar Root CA, O=Ministerie BZK, C=NL"
private const val HEALTH_REGISTRAR_CA = "CN=Health Registrar CA, O=Ministry of Health, C=NL"
private const val INTERMEDIATE_CA = "CN=Registrar CA, O=Ministerie BZK, C=NL"
private const val REGISTRAR_SIGNER = "CN=Registrar Signer, O=Ministerie BZK, C=NL"

private fun authorizedCertificateSubjects(vararg subjectDns: String): String =
    """
    {
      "policy_uri": "$POLICY_URI",
      "policy": {"authorized_cert_subject_DNs": [${subjectDns.joinToString { "\"$it\"" }}]}
    }
    """

/**
 * The chain that signed a registration certificate, signer first: a signer certificate issued by an
 * intermediate CA, issued by a root CA that the chain does not include.
 */
private val registrationSignerChain: List<X509Certificate> by lazy {
    val root = ecKeyPair()
    val intermediate = ecKeyPair()
    val signer = ecKeyPair()
    listOf(
        issuedCertificate(REGISTRAR_SIGNER, signer, INTERMEDIATE_CA, intermediate),
        issuedCertificate(INTERMEDIATE_CA, intermediate, ROOT_CA, root),
    )
}

private fun evaluateWithSignerChain(policy: String): DisclosurePolicyResult =
    evaluateDocument(
        policyJson(policy),
        RELYING_PARTY,
        RegistrationCertificateResult.Verified(registration("LEIXG-1"), signerChain = registrationSignerChain),
    )

private fun ecKeyPair(): KeyPair =
    KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

private fun issuedCertificate(
    subject: String,
    subjectKeyPair: KeyPair,
    issuer: String,
    issuerKeyPair: KeyPair,
): X509Certificate = issuedCertificate(subject, subjectKeyPair.public, issuer, issuerKeyPair.private)

private fun issuedCertificate(
    subject: String,
    subjectKey: PublicKey,
    issuer: String,
    signingKey: PrivateKey,
): X509Certificate {
    val now = Instant.now()
    val builder = JcaX509v3CertificateBuilder(
        X500Name(issuer),
        BigInteger(64, SecureRandom()),
        Date.from(now.minusSeconds(3600)),
        Date.from(now.plusSeconds(86400)),
        X500Name(subject),
        subjectKey,
    )
    val signer = JcaContentSignerBuilder("SHA256withECDSA").build(signingKey)
    return JcaX509CertificateConverter().getCertificate(builder.build(signer))
}

private const val PID_NAMESPACE = "eu.europa.ec.eudi.pid.1"
private const val PID_VCT = "urn:eudi:pid:1"

/** A policy of the document that the relying party in the tests does not meet. */
private const val DOCUMENT_RESTRICTED = """{"authorized_rp_ids": ["LEIXG-2, Service 1"]}"""

private val FAMILY_NAME = mdocClaim("family_name")
private val PORTRAIT = mdocClaim("portrait")
private val STREET_ADDRESS = jsonClaim("address", "street_address")
private val LOCALITY = jsonClaim("address", "locality")
private val GIVEN_NAME = jsonClaim("given_name")

private fun mdocClaim(dataElement: String) = MdocRequestedClaim(
    docType = PID_NAMESPACE,
    namespaceName = PID_NAMESPACE,
    dataElementName = dataElement,
    intentToRetain = false,
)

private fun jsonClaim(vararg path: String) = jsonClaim(*path.map { JsonPrimitive(it) }.toTypedArray())

private fun jsonClaim(vararg path: JsonElement) = JsonRequestedClaim(
    vctValues = listOf(PID_VCT),
    claimPath = JsonArray(path.toList()),
)

private fun withClaimPolicies(policy: String, vararg claimPolicies: String): String =
    """
    {
      "policy_uri": "$POLICY_URI",
      "policy": $policy,
      "extensions": {"specific_attribute_policies": {${claimPolicies.joinToString()}}}
    }
    """

/** Evaluates [policy] for a relying party with the verified registration identifier `LEIXG-1`. */
private fun evaluateClaims(policy: String, vararg claims: RequestedClaim, vct: String? = null): DisclosurePolicyEvaluation =
    evaluateDisclosurePolicy(
        policyJson(policy),
        RELYING_PARTY,
        RegistrationCertificateResult.Verified(registration("LEIXG-1")),
        relyingPartyAuthenticated = true,
        claims = claims.toList(),
        vct = vct,
    )

/** An offer from an issuer without display properties, as [Offer.OfferedDocument] needs one. */
private fun offer(): Offer {
    val credentialOffer = mockk<CredentialOffer>(relaxed = true) {
        every { credentialIssuerIdentifier } returns CredentialIssuerId("https://issuer.example.com").getOrThrow()
    }
    return mockk {
        every { this@mockk.credentialOffer } returns credentialOffer
        every { issuerMetadata } returns mockk<CredentialIssuerMetadata>(relaxed = true) {
            every { display } returns emptyList()
        }
    }
}

private fun documentWithPolicy(policy: String, format: DocumentFormat = MsoMdocFormat(PID_NAMESPACE)): Document = mockk {
    every { this@mockk.format } returns format
    every { issuerMetadata } returns IssuerMetadata(
        documentConfigurationIdentifier = "employee_card",
        display = emptyList(),
        claims = null,
        credentialIssuerIdentifier = "https://issuer.example.com",
        issuerDisplay = null,
        embeddedDisclosurePolicy = policyJson(policy),
    )
}

private fun request(
    accessCertificates: List<X509Certificate>,
    trusted: Boolean = true,
    registration: WrpRegistrationInfo? = null,
): ProcessedRequest.Success = object : ProcessedRequest.Success(
    presentmentData = mockk(),
    requester = Requester(
        requesterIdentities = accessCertificates.map {
            OpenID4VPRequesterIdentity(X509CertChain.fromJavaX509Certificates(listOf(it)), "verifier.example.com")
        }
    ),
    trustMetadata = if (trusted) TrustMetadata() else null,
    wrpRegistration = registration,
) {
    override suspend fun generateResponse(
        selection: CredentialSelection,
        keyUnlockData: Map<String, KeyUnlockData>,
    ): ResponseResult = error("not used")
}

private fun certificate(identifierType: ASN1ObjectIdentifier, identifier: String): X509Certificate {
    val subject = X500NameBuilder(BCStyle.INSTANCE)
        .addRDN(BCStyle.CN, "Test Relying Party")
        .addRDN(identifierType, identifier)
        .build()
    val keyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()
    val now = Instant.now()
    val builder = JcaX509v3CertificateBuilder(
        subject,
        BigInteger(64, SecureRandom()),
        Date.from(now.minusSeconds(3600)),
        Date.from(now.plusSeconds(86400)),
        subject,
        keyPair.public,
    )
    val signer = JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private)
    return JcaX509CertificateConverter().getCertificate(builder.build(signer))
}
