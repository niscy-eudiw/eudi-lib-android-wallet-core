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

import eu.europa.ec.eudi.openid4vci.AuthorizationCodeDPoPBindingMethod
import eu.europa.ec.eudi.openid4vci.AuthorizationResponseIssChecking
import kotlin.test.Test
import kotlin.test.assertEquals

class OpenId4VciManagerConfigBuilderAuthorizationCodeTest {

    private fun builder() = OpenId4VciManager.Config.Builder()
        .withClientAuthenticationType(OpenId4VciManager.ClientAuthenticationType.None("testClientId"))
        .withAuthFlowRedirectionURI("app://redirect")

    @Test
    fun `ConfigBuilder defaults to iss checking if supported and binding with the DPoP header`() {
        val config = builder().build()

        assertEquals(AuthorizationResponseIssChecking.IfSupported, config.authResponseIssChecking)
        assertEquals(AuthorizationCodeDPoPBindingMethod.DPoPHeader, config.authorizationCodeDPoPBinding)
    }

    @Test
    fun `Config constructor defaults match the ConfigBuilder defaults`() {
        val config = OpenId4VciManager.Config(
            clientAuthenticationType = OpenId4VciManager.ClientAuthenticationType.None("testClientId"),
            authFlowRedirectionURI = "app://redirect",
        )

        assertEquals(builder().build().authResponseIssChecking, config.authResponseIssChecking)
        assertEquals(builder().build().authorizationCodeDPoPBinding, config.authorizationCodeDPoPBinding)
    }

    @Test
    fun `ConfigBuilder sets the iss checking policy`() {
        listOf(
            AuthorizationResponseIssChecking.Never,
            AuthorizationResponseIssChecking.IfSupported,
            AuthorizationResponseIssChecking.Required,
        ).forEach { policy ->
            val config = builder().withAuthorizationResponseIssChecking(policy).build()

            assertEquals(policy, config.authResponseIssChecking)
        }
    }

    @Test
    fun `ConfigBuilder sets the authorization code DPoP binding method`() {
        AuthorizationCodeDPoPBindingMethod.entries.forEach { method ->
            val config = builder().withAuthorizationCodeDPoPBinding(method).build()

            assertEquals(method, config.authorizationCodeDPoPBinding)
        }
    }
}
