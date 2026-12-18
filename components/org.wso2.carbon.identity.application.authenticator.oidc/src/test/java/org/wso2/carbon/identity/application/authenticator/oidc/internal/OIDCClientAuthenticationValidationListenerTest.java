/*
 * Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.application.authenticator.oidc.internal;

import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.invocation.InvocationOnMock;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authenticator.oidc.OIDCAuthenticatorConstants;
import org.wso2.carbon.identity.application.authenticator.oidc.util.OIDCClientAuthenticationUtil;
import org.wso2.carbon.identity.application.authenticator.oidc.util.OIDCErrorConstants;
import org.wso2.carbon.identity.application.common.model.FederatedAuthenticatorConfig;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.application.common.model.Property;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.idp.mgt.IdentityProviderManagementClientException;
import org.wso2.carbon.idp.mgt.IdentityProviderManagementException;

import java.util.Arrays;
import java.util.Collections;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.fail;

/**
 * Tests for {@link OIDCClientAuthenticationValidationListener}.
 */
public class OIDCClientAuthenticationValidationListenerTest {

    private static final String TENANT = "carbon.super";
    private static final String TOKEN_EP = "https://op.example.com/oauth2/token";

    private static final String SERVER_ISSUER = "https://localhost:9443/oauth2/token";

    private final OIDCClientAuthenticationValidationListener listener =
            new OIDCClientAuthenticationValidationListener();
    private MockedStatic<OIDCClientAuthenticationUtil> util;
    private boolean issuerLookupFails;

    /**
     * Resolving the server issuers needs a running server, so the lookup returns a fixed issuer. Every other util
     * method runs for real.
     */
    @BeforeMethod
    public void setUp() {

        issuerLookupFails = false;
        util = Mockito.mockStatic(OIDCClientAuthenticationUtil.class, this::answer);
    }

    @AfterMethod
    public void tearDown() {

        util.close();
    }

    private Object answer(InvocationOnMock invocation) throws Throwable {

        if (!"getServerIssuers".equals(invocation.getMethod().getName())) {
            return invocation.callRealMethod();
        }
        if (issuerLookupFails) {
            throw new IdentityOAuth2Exception("lookup failed");
        }
        return Collections.singleton(SERVER_ISSUER);
    }

    @Test
    public void testValidConnectionIsAccepted() throws Exception {

        IdentityProvider idp = idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME,
                OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT, null);

        assertTrue(listener.doPreAddIdP(idp, TENANT));
        assertTrue(listener.doPreUpdateIdP("okta", idp, TENANT));
        assertTrue(listener.doPreUpdateIdPByResourceId("id", idp, TENANT));
    }

    @Test
    public void testLegacyConnectionWithoutSecretIsAccepted() throws Exception {

        assertTrue(listener.doPreUpdateIdPByResourceId("id",
                idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME, null, null), TENANT));
    }

    @Test
    public void testOtherAuthenticatorsAreIgnored() throws Exception {

        assertTrue(listener.doPreAddIdP(idp("GoogleOIDCAuthenticator", "unknown", null), TENANT));
    }

    @Test
    public void testInvalidConnectionIsRejectedOnAdd() throws Exception {

        assertRejected(() -> listener.doPreAddIdP(idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME,
                OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, null), TENANT));
    }

    @Test
    public void testInvalidConnectionIsRejectedOnUpdate() throws Exception {

        IdentityProvider idp = idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME, "Private_Key_JWT", null);
        assertRejected(() -> listener.doPreUpdateIdP("okta", idp, TENANT));
        assertRejected(() -> listener.doPreUpdateIdPByResourceId("id", idp, TENANT));
    }

    @Test
    public void testPrivateKeyJwtWithServerIssuerAsClientIdIsRejected() throws Exception {

        IdentityProvider idp = idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME, SERVER_ISSUER + "/",
                OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT, null);
        assertRejected(() -> listener.doPreAddIdP(idp, TENANT));
        assertRejected(() -> listener.doPreUpdateIdP("okta", idp, TENANT));
        assertRejected(() -> listener.doPreUpdateIdPByResourceId("id", idp, TENANT));
    }

    @Test
    public void testOnlyPrivateKeyJwtChecksTheServerIssuers() throws Exception {

        assertTrue(listener.doPreAddIdP(idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME, SERVER_ISSUER,
                OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH, null), TENANT));
        assertTrue(listener.doPreAddIdP(idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME, SERVER_ISSUER,
                OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, "secret"), TENANT));
    }

    @Test
    public void testIssuerLookupFailureFailsTheSave() {

        issuerLookupFails = true;
        try {
            listener.doPreAddIdP(idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME,
                    OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT, null), TENANT);
            fail("Expected the save to fail.");
        } catch (IdentityProviderManagementException e) {
            assertFalse(e instanceof IdentityProviderManagementClientException);
        }
    }

    @DataProvider(name = "basicAuthFlagAlignment")
    public Object[][] basicAuthFlagAlignment() {

        return new Object[][]{
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, "false", "true"},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_POST, "true", "false"},
                {OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT, "true", "false"},
                {OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH, "true", "false"},
        };
    }

    @Test(dataProvider = "basicAuthFlagAlignment")
    public void testBasicAuthFlagFollowsMethodWhenBothAreSent(String method, String sentFlag, String savedFlag)
            throws Exception {

        IdentityProvider idp = withBasicAuthFlag(idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME, method,
                "secret"), sentFlag);

        assertTrue(listener.doPreUpdateIdPByResourceId("id", idp, TENANT));
        assertEquals(basicAuthFlag(idp), savedFlag);
    }

    @Test
    public void testBasicAuthFlagIsKeptWithoutMethod() throws Exception {

        IdentityProvider idp = withBasicAuthFlag(idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME, null,
                "secret"), "true");

        assertTrue(listener.doPreAddIdP(idp, TENANT));
        assertEquals(basicAuthFlag(idp), "true");
    }

    @Test
    public void testBasicAuthFlagIsNotAddedWhenNotSent() throws Exception {

        IdentityProvider idp = idp(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME,
                OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, "secret");

        assertTrue(listener.doPreUpdateIdP("okta", idp, TENANT));
        assertNull(basicAuthFlag(idp));
        assertEquals(idp.getFederatedAuthenticatorConfigs()[0].getProperties().length, 4);
    }

    private static IdentityProvider withBasicAuthFlag(IdentityProvider idp, String value) {

        FederatedAuthenticatorConfig config = idp.getFederatedAuthenticatorConfigs()[0];
        Property[] properties = Arrays.copyOf(config.getProperties(), config.getProperties().length + 1);
        properties[properties.length - 1] = property(OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED, value);
        config.setProperties(properties);
        return idp;
    }

    private static String basicAuthFlag(IdentityProvider idp) {

        for (Property property : idp.getFederatedAuthenticatorConfigs()[0].getProperties()) {
            if (OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED.equals(property.getName())) {
                return property.getValue();
            }
        }
        return null;
    }

    @Test
    public void testErrorCodeIsUnique() {

        String code = OIDCErrorConstants.ErrorMessages.INVALID_CLIENT_AUTHENTICATION_CONFIG.getCode();
        for (OIDCErrorConstants.ErrorMessages message : OIDCErrorConstants.ErrorMessages.values()) {
            if (message != OIDCErrorConstants.ErrorMessages.INVALID_CLIENT_AUTHENTICATION_CONFIG) {
                assertFalse(code.equals(message.getCode()), message + " also uses " + code);
            }
        }
    }

    private interface ListenerCall {

        void run() throws Exception;
    }

    private static void assertRejected(ListenerCall call) throws Exception {

        try {
            call.run();
            fail("Expected the connection to be rejected.");
        } catch (IdentityProviderManagementClientException e) {
            assertEquals(e.getErrorCode(), "OID-60019");
        }
    }

    private static IdentityProvider idp(String authenticatorName, String method, String clientSecret) {

        return idp(authenticatorName, "client", method, clientSecret);
    }

    private static IdentityProvider idp(String authenticatorName, String clientId, String method,
                                        String clientSecret) {

        FederatedAuthenticatorConfig config = new FederatedAuthenticatorConfig();
        config.setName(authenticatorName);
        config.setProperties(new Property[]{
                property(OIDCAuthenticatorConstants.CLIENT_ID, clientId),
                property(OIDCAuthenticatorConstants.CLIENT_SECRET, clientSecret),
                property(OIDCAuthenticatorConstants.OAUTH2_TOKEN_URL, TOKEN_EP),
                property(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method)});
        IdentityProvider idp = new IdentityProvider();
        idp.setIdentityProviderName("okta");
        idp.setFederatedAuthenticatorConfigs(new FederatedAuthenticatorConfig[]{config});
        return idp;
    }

    private static Property property(String name, String value) {

        Property property = new Property();
        property.setName(name);
        property.setValue(value);
        return property;
    }
}
