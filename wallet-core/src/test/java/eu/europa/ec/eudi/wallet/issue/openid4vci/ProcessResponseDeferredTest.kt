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
package eu.europa.ec.eudi.wallet.issue.openid4vci

import eu.europa.ec.eudi.openid4vci.AuthorizedRequest
import eu.europa.ec.eudi.openid4vci.ClientAuthentication
import eu.europa.ec.eudi.openid4vci.CredentialConfigurationIdentifier
import eu.europa.ec.eudi.openid4vci.CredentialIssuerEndpoint
import eu.europa.ec.eudi.openid4vci.CredentialIssuerId
import eu.europa.ec.eudi.openid4vci.CredentialIssuerMetadata
import eu.europa.ec.eudi.openid4vci.Issuer
import eu.europa.ec.eudi.openid4vci.SdJwtVcCredential
import eu.europa.ec.eudi.openid4vci.SubmissionOutcome
import eu.europa.ec.eudi.openid4vci.TransactionId
import eu.europa.ec.eudi.wallet.document.DeferredDocument
import eu.europa.ec.eudi.wallet.document.DocumentId
import eu.europa.ec.eudi.wallet.document.DocumentManager
import eu.europa.ec.eudi.wallet.document.Outcome
import eu.europa.ec.eudi.wallet.document.UnsignedDocument
import eu.europa.ec.eudi.wallet.document.format.SdJwtVcFormat
import eu.europa.ec.eudi.wallet.internal.crypto.DataSealer
import eu.europa.ec.eudi.wallet.internal.crypto.SoftwareAeadCipher
import eu.europa.ec.eudi.wallet.issue.openid4vci.tokens.IssuanceMetadataStore
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import kotlin.time.Duration.Companion.seconds

@RunWith(RobolectricTestRunner::class)
class ProcessResponseDeferredTest {

    private val unsignedDocument = mockk<UnsignedDocument> {
        every { id } returns "unsigned-doc-id"
        every { name } returns "Test Document"
        every { format } returns SdJwtVcFormat("test.vct")
    }
    private val deferredDocument = mockk<DeferredDocument> {
        every { id } returns "deferred-doc-id"
        every { name } returns "Test Document"
        every { format } returns SdJwtVcFormat("test.vct")
    }
    private val documentManager = mockk<DocumentManager>(relaxed = true) {
        every { storeDeferredDocument(any(), any()) } returns Outcome.success(deferredDocument)
    }
    private val deferredDocumentIds = mutableListOf<DocumentId>()
    private val issuer = mockk<Issuer> {
        every { credentialOffer.credentialIssuerMetadata } returns CredentialIssuerMetadata(
            credentialIssuerIdentifier = CredentialIssuerId(ISSUER).getOrThrow(),
            credentialEndpoint = CredentialIssuerEndpoint("$ISSUER/credential").getOrThrow(),
            credentialConfigurationsSupported = mapOf(
                CredentialConfigurationIdentifier("test-configuration") to
                    SdJwtVcCredential(credentialMetadata = null, type = "test.vct"),
            ),
            issuerInfo = null,
        )
    }
    private val deferred = SubmissionOutcome.Deferred(
        transactionId = TransactionId("transaction-1"),
        interval = 48.seconds,
    )

    @After
    fun tearDown() {
        unmockkStatic(DeferredContext::toBytes)
    }

    private fun createProcessResponse(listener: OpenId4VciManager.OnResult<IssueEvent>) = ProcessResponse(
        documentManager = documentManager,
        deferredContextFactory = { keyAliases, _, clientAttestationPopKeyId, dPoPKeyAlias ->
            DeferredContext(mockk(), keyAliases, clientAttestationPopKeyId, dPoPKeyAlias)
        },
        clientAttestationPopKeyId = null,
        listener = listener,
        issuedDocumentIds = mutableListOf(),
        deferredDocumentIds = deferredDocumentIds,
        authorizedRequest = mockk<AuthorizedRequest>(relaxed = true),
        issuer = issuer,
        documentToConfigurationMap = emptyMap(),
        dpopKeyAlias = null,
        issuanceMetadataStore = mockk<IssuanceMetadataStore>(relaxed = true),
        tokenSealer = DataSealer(SoftwareAeadCipher()),
        clientAuthentication = mockk<ClientAuthentication>(relaxed = true),
    )

    @Test
    fun deferredIssuanceCarriesTheIssuersInterval() = runTest {
        mockkStatic(DeferredContext::toBytes)
        every { any<DeferredContext>().toBytes(any(), any()) } returns byteArrayOf(1)

        var capturedEvent: IssueEvent? = null
        val listener = OpenId4VciManager.OnResult<IssueEvent> { capturedEvent = it }

        createProcessResponse(listener)
            .processSubmittedRequest(unsignedDocument, listOf("key-alias-1"), deferred)

        assertTrue("Expected DocumentDeferred but got $capturedEvent",
            capturedEvent is IssueEvent.DocumentDeferred)
        val documentDeferred = capturedEvent as IssueEvent.DocumentDeferred
        assertEquals(deferredDocument, documentDeferred.document)
        assertEquals(48.seconds, documentDeferred.interval)
        assertEquals(listOf("deferred-doc-id"), deferredDocumentIds)
    }

    private companion object {
        const val ISSUER = "https://issuer.example.com"
    }
}
