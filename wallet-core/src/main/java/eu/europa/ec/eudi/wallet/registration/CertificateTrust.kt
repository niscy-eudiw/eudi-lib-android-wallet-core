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

package eu.europa.ec.eudi.wallet.registration

import eu.europa.ec.eudi.etsi1196x2.consultation.CertificationChainValidation
import eu.europa.ec.eudi.etsi1196x2.consultation.IsChainTrustedForEUDIW
import eu.europa.ec.eudi.etsi1196x2.consultation.VerificationContext
import eu.europa.ec.eudi.iso18013.transfer.readerauth.ReaderTrustStore
import eu.europa.ec.eudi.iso18013.transfer.readerauth.ReaderTrustStoreImpl
import eu.europa.ec.eudi.iso18013.transfer.readerauth.RevocationPolicy
import eu.europa.ec.eudi.wallet.internal.e
import eu.europa.ec.eudi.wallet.logging.Logger
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate

private const val TAG = "CertificateTrust"

/**
 * Establishes whether a certificate chain is trusted.
 *
 */
fun interface CertificateTrust {

    /**
     * Returns whether the given certificate [chain] is trusted, the leaf certificate first.
     */
    suspend fun isTrusted(chain: List<X509Certificate>): Boolean

    /**
     * Returns the certification path that establishes the trust in the given certificate [chain]: the
     * leaf certificate first and the trust anchor last, or null if the chain is not trusted.
     * Certificates of the chain beyond the trust anchor are not part of the path.
     *
     * The default implementation does not know the path beyond the leaf certificate, so it returns
     * only the leaf certificate when [isTrusted] accepts the chain.
     */
    suspend fun trustedPath(chain: List<X509Certificate>): List<X509Certificate>? =
        if (isTrusted(chain)) chain.take(1) else null
}

/** Adapts a [ReaderTrustStore] to a [CertificateTrust]. */
internal fun ReaderTrustStore.asCertificateTrust(): CertificateTrust = object : CertificateTrust {
    override suspend fun isTrusted(chain: List<X509Certificate>): Boolean =
        validateCertificationTrustPath(chain)

    override suspend fun trustedPath(chain: List<X509Certificate>): List<X509Certificate>? =
        validatedCertificationTrustPath(chain)
}

/**
 * Adapts an ETSI [IsChainTrustedForEUDIW] to a [CertificateTrust] for the given
 * [verificationContext].
 */
internal fun IsChainTrustedForEUDIW<List<X509Certificate>, TrustAnchor>.asCertificateTrust(
    verificationContext: VerificationContext,
    logger: Logger? = null,
): CertificateTrust = EtsiCertificateTrust(this, verificationContext, logger)

/**
 * A [CertificateTrust] backed by an ETSI [IsChainTrustedForEUDIW] for the given
 * [verificationContext]. The trusted path ends with the trust anchor of the ETSI validation.
 */
internal class EtsiCertificateTrust(
    private val isChainTrusted: IsChainTrustedForEUDIW<List<X509Certificate>, TrustAnchor>,
    private val verificationContext: VerificationContext,
    private val logger: Logger? = null,
) : CertificateTrust {

    override suspend fun isTrusted(chain: List<X509Certificate>): Boolean = trustAnchor(chain) != null

    override suspend fun trustedPath(chain: List<X509Certificate>): List<X509Certificate>? =
        trustAnchor(chain)?.let { chain.pathTo(it) }

    private suspend fun trustAnchor(chain: List<X509Certificate>): TrustAnchor? =
        try {
            (isChainTrusted(chain, verificationContext) as? CertificationChainValidation.Trusted)?.trustAnchor
        } catch (@Suppress("TooGenericExceptionCaught") e: Exception) {
            logger?.e(TAG, "chain trust evaluation failed: ${e.message}", e)
            null
        }
}

/**
 * The certification path from the leaf certificate of this trusted chain to the given [anchor]: the
 * certificates of the chain up to the one the anchor certificate signed, followed by the anchor
 * certificate. When the anchor certificate is itself in the chain, as with direct trust, the path ends
 * there. Only the leaf certificate is returned when the anchor has no certificate or no certificate of
 * the chain links to it, since the path is then not known.
 */
private fun List<X509Certificate>.pathTo(anchor: TrustAnchor): List<X509Certificate> {
    val anchorCertificate = anchor.trustedCert ?: return take(1)
    val anchorIndex = indexOf(anchorCertificate)
    if (anchorIndex >= 0) return take(anchorIndex) + anchorCertificate
    val signedIndex = indexOfFirst { it.isSignedBy(anchorCertificate) }
    return if (signedIndex >= 0) take(signedIndex + 1) + anchorCertificate else take(1)
}

private fun X509Certificate.isSignedBy(issuer: X509Certificate): Boolean =
    issuerX500Principal == issuer.subjectX500Principal &&
        runCatching { verify(issuer.publicKey) }.isSuccess

/**
 * The trust for the signer of a registration certificate: the configured [trustedCertificates], else
 * the ETSI registration certificate context of [etsiSource].
 */
internal fun registrationCertificateTrust(
    trustedCertificates: List<X509Certificate>?,
    revocationPolicy: RevocationPolicy,
    etsiSource: IsChainTrustedForEUDIW<List<X509Certificate>, TrustAnchor>?,
    logger: Logger? = null,
): CertificateTrust? =
    trustedCertificates?.asCertificateTrust(revocationPolicy)
        ?: etsiSource?.asCertificateTrust(
            VerificationContext.WalletRelyingPartyRegistrationCertificate,
            logger = logger
        )

/**
 * The trust for the signer of a registration certificate's status list: the configured
 * [statusListTrustedCertificates], else the ETSI registration certificate status context of
 * [etsiSource].
 */
internal fun registrationStatusTrust(
    statusListTrustedCertificates: List<X509Certificate>?,
    revocationPolicy: RevocationPolicy,
    etsiSource: IsChainTrustedForEUDIW<List<X509Certificate>, TrustAnchor>?,
    logger: Logger? = null,
): CertificateTrust? =
    statusListTrustedCertificates?.asCertificateTrust(revocationPolicy)
        ?: etsiSource?.asCertificateTrust(
            VerificationContext.WalletRelyingPartyRegistrationCertificateStatus,
            logger = logger,
        )

/**
 * Validates chains against these certificates as trust anchors, without the ISO/IEC 18013-5 reader
 * certificate profile checks.
 */
private fun List<X509Certificate>.asCertificateTrust(revocationPolicy: RevocationPolicy): CertificateTrust =
    ReaderTrustStoreImpl(this, profileValidation = { _, _ -> true }, revocationPolicy = revocationPolicy)
        .asCertificateTrust()
