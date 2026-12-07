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

package org.wso2.carbon.identity.application.authenticator.oidc.util;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.apache.oltu.oauth2.client.request.OAuthClientRequest;
import org.apache.oltu.oauth2.common.exception.OAuthSystemException;
import org.apache.oltu.oauth2.common.message.types.GrantType;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authenticator.oidc.CustomURLConnectionClient;
import org.wso2.carbon.identity.application.authenticator.oidc.OIDCAuthenticatorConstants;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import javax.net.ssl.KeyManager;
import javax.net.ssl.X509KeyManager;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;

/**
 * Unit tests for {@link OIDCClientAuthenticationUtil}.
 */
public class OIDCClientAuthenticationUtilTest {

    private static final String CLIENT_ID = "federated-client";
    private static final String CLIENT_SECRET = "federated-secret";
    private static final String TOKEN_EP = "https://op.example.com/oauth2/token";
    private static final String HTTP_TOKEN_EP = "http://op.example.com/oauth2/token";
    private static final String TENANT = "carbon.super";
    private static final String KID = "test-kid";
    private static final String SERVER_ISSUER = "https://localhost:9443/oauth2/token";
    private static final String RESIDENT_IDP_ENTITY_ID = "localhost";

    private PrivateKey privateKey;
    private Certificate certificate;

    @BeforeClass
    public void setUpClass() throws Exception {

        // A real key and self-signed certificate. The JDK has no public certificate builder, so use keytool.
        File keyStoreFile = File.createTempFile("client-auth", ".p12");
        keyStoreFile.delete();
        keyStoreFile.deleteOnExit();
        Process keytool = new ProcessBuilder(System.getProperty("java.home") + File.separator + "bin" +
                File.separator + "keytool", "-genkeypair", "-alias", "client", "-keyalg", "RSA", "-keysize", "2048",
                "-dname", "CN=federated-client", "-validity", "1", "-storetype", "PKCS12", "-keystore",
                keyStoreFile.getAbsolutePath(), "-storepass", "changeit").redirectErrorStream(true).start();
        assertEquals(keytool.waitFor(), 0);
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(keyStoreFile)) {
            keyStore.load(in, "changeit".toCharArray());
        }
        privateKey = (PrivateKey) keyStore.getKey("client", "changeit".toCharArray());
        certificate = keyStore.getCertificate("client");
    }

    @Test
    public void testClientAuthenticationMethodFallsBackToBasicAuthFlag() {

        Map<String, String> props = new HashMap<>();
        assertEquals(OIDCClientAuthenticationUtil.getClientAuthenticationMethod(props),
                OIDCClientAuthenticationUtil.CLIENT_SECRET_POST);
        props.put(OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED, "true");
        assertEquals(OIDCClientAuthenticationUtil.getClientAuthenticationMethod(props),
                OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC);
        // The explicit method wins over the existing flag.
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, "private_key_jwt");
        assertEquals(OIDCClientAuthenticationUtil.getClientAuthenticationMethod(props),
                OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT);
    }

    @Test(expectedExceptions = OAuthSystemException.class)
    public void testUnsupportedMethodRejected() throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, "client_secret_jwt");
        build(props, TOKEN_EP);
    }

    @Test
    public void testClientSecretBasic() throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED, "true");

        OAuthClientRequest request = build(props, TOKEN_EP);

        String expected = Base64.getEncoder().encodeToString(
                (CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
        assertEquals(request.getHeader("Authorization"), "Basic " + expected);
        Map<String, String> body = parseBody(request.getBody());
        assertFalse(body.containsKey("client_id"));
        assertFalse(body.containsKey("client_secret"));
    }

    @Test
    public void testClientSecretPost() throws Exception {

        OAuthClientRequest request = build(baseProps(), TOKEN_EP);

        assertNull(request.getHeader("Authorization"));
        Map<String, String> body = parseBody(request.getBody());
        assertEquals(body.get("client_id"), CLIENT_ID);
        assertEquals(body.get("client_secret"), CLIENT_SECRET);
    }

    @DataProvider
    public Object[][] missingClientSecrets() {

        return new Object[][]{
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, null},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, " "},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_POST, null},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_POST, ""}};
    }

    @Test(dataProvider = "missingClientSecrets", expectedExceptions = OAuthSystemException.class)
    public void testSecretMethodsRequireClientSecret(String method, String clientSecret) throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method);
        props.put(OIDCAuthenticatorConstants.CLIENT_SECRET, clientSecret);
        build(props, TOKEN_EP);
    }

    @Test
    public void testLegacyPostWithoutSecretSendsOnlyClientId() throws Exception {

        Map<String, String> props = baseProps();
        props.remove(OIDCAuthenticatorConstants.CLIENT_SECRET);

        Map<String, String> body = parseBody(build(props, TOKEN_EP).getBody());

        assertEquals(body.get("client_id"), CLIENT_ID);
        assertFalse(body.containsKey("client_secret"));
    }

    @DataProvider
    public Object[][] validClientAuthenticationSettings() {

        return new Object[][]{
                {null, null, TOKEN_EP},
                {null, null, HTTP_TOKEN_EP},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, CLIENT_SECRET, HTTP_TOKEN_EP},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_POST, CLIENT_SECRET, TOKEN_EP},
                {OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT, null, TOKEN_EP},
                {OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH, null, TOKEN_EP}};
    }

    @Test(dataProvider = "validClientAuthenticationSettings")
    public void testValidClientAuthenticationSettings(String method, String clientSecret, String tokenEndpoint) {

        assertNull(OIDCClientAuthenticationUtil.validateClientAuthentication(
                settings(method, CLIENT_ID, clientSecret, tokenEndpoint)));
    }

    @DataProvider
    public Object[][] invalidClientAuthenticationSettings() {

        return new Object[][]{
                {"client_secret_jwt", CLIENT_ID, CLIENT_SECRET, TOKEN_EP},
                {"Private_Key_JWT", CLIENT_ID, null, TOKEN_EP},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, CLIENT_ID, null, TOKEN_EP},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_POST, CLIENT_ID, " ", TOKEN_EP},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_POST, null, CLIENT_SECRET, TOKEN_EP},
                {OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT, null, null, TOKEN_EP},
                {OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT, CLIENT_ID, null, HTTP_TOKEN_EP},
                {OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH, CLIENT_ID, null, HTTP_TOKEN_EP},
                {OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH, CLIENT_ID, null, null},
                {"self_signed_tls_client_auth", CLIENT_ID, null, TOKEN_EP}};
    }

    @Test(dataProvider = "invalidClientAuthenticationSettings")
    public void testInvalidClientAuthenticationSettings(String method, String clientId, String clientSecret,
                                                        String tokenEndpoint) {

        assertNotNull(OIDCClientAuthenticationUtil.validateClientAuthentication(
                settings(method, clientId, clientSecret, tokenEndpoint)));
    }

    @Test
    public void testSecretMethodsKeepTheirDebugMessages() {

        assertEquals(OIDCClientAuthenticationUtil.getClientAuthenticationLogMessage(
                        OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC, TOKEN_EP),
                "Authenticating to token endpoint: " + TOKEN_EP + " with HTTP basic authentication scheme.");
        assertEquals(OIDCClientAuthenticationUtil.getClientAuthenticationLogMessage(
                        OIDCClientAuthenticationUtil.CLIENT_SECRET_POST, TOKEN_EP),
                "Authenticating to token endpoint: " + TOKEN_EP + " including client credentials in request body.");
        assertEquals(OIDCClientAuthenticationUtil.getClientAuthenticationLogMessage(
                        OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT, TOKEN_EP),
                "Authenticating to token endpoint: " + TOKEN_EP + " with private_key_jwt client authentication.");
    }

    @Test
    public void testMutualTlsNeedsNoClientSecret() throws Exception {

        Map<String, String> props = baseProps();
        props.remove(OIDCAuthenticatorConstants.CLIENT_SECRET);
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD,
                OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH);

        assertEquals(parseBody(build(props, TOKEN_EP).getBody()).get("client_id"), CLIENT_ID);
    }

    @Test
    public void testClientAssertion() throws Exception {

        String assertion = OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, TOKEN_EP, privateKey, KID, true);

        SignedJWT jwt = SignedJWT.parse(assertion);
        assertTrue(jwt.verify(new RSASSAVerifier((RSAPublicKey) certificate.getPublicKey())));
        assertEquals(jwt.getHeader().getAlgorithm(), JWSAlgorithm.RS256);
        assertEquals(jwt.getHeader().getKeyID(), KID);
        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        assertEquals(claims.getIssuer(), CLIENT_ID);
        assertEquals(claims.getSubject(), CLIENT_ID);
        assertEquals(claims.getAudience(), Collections.singletonList(TOKEN_EP));
        assertNotNull(claims.getJWTID());
        assertEquals(claims.getExpirationTime().getTime() - claims.getIssueTime().getTime(),
                OIDCClientAuthenticationUtil.CLIENT_ASSERTION_VALIDITY_MILLIS);
        assertEquals(jwt.getHeader().getType().getType(), "client-authentication+jwt");
    }

    @Test
    public void testClientAssertionWithoutExplicitTyping() throws Exception {

        String assertion = OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, TOKEN_EP, privateKey, KID,
                false);

        SignedJWT jwt = SignedJWT.parse(assertion);
        assertTrue(jwt.verify(new RSASSAVerifier((RSAPublicKey) certificate.getPublicKey())));
        assertNull(jwt.getHeader().getType());
    }

    @DataProvider
    public Object[][] serverIssuerClientIds() {

        return new Object[][]{
                {SERVER_ISSUER},
                {SERVER_ISSUER + "/"},
                {" " + SERVER_ISSUER + " "},
                {"HTTPS://LOCALHOST:9443/oauth2/token"},
                {RESIDENT_IDP_ENTITY_ID}};
    }

    @Test(dataProvider = "serverIssuerClientIds")
    public void testClientIdThatIsAServerIssuerIsRejected(String clientId) {

        assertNotNull(OIDCClientAuthenticationUtil.validateClientAssertionIssuer(clientId,
                Arrays.asList(SERVER_ISSUER, RESIDENT_IDP_ENTITY_ID)));
    }

    @DataProvider
    public Object[][] otherClientIds() {

        return new Object[][]{
                {CLIENT_ID},
                {SERVER_ISSUER + "/extra"},
                {"https://localhost:9443/t/other.com/oauth2/token"},
                {null},
                {" "}};
    }

    @Test(dataProvider = "otherClientIds")
    public void testOtherClientIdsAreAccepted(String clientId) {

        assertNull(OIDCClientAuthenticationUtil.validateClientAssertionIssuer(clientId,
                Arrays.asList(SERVER_ISSUER, RESIDENT_IDP_ENTITY_ID)));
    }

    @Test
    public void testClientIdIsAcceptedWithoutServerIssuers() {

        assertNull(OIDCClientAuthenticationUtil.validateClientAssertionIssuer(SERVER_ISSUER, null));
        assertNull(OIDCClientAuthenticationUtil.validateClientAssertionIssuer(SERVER_ISSUER,
                Collections.emptySet()));
    }

    @Test
    public void testClientAssertionUsesFreshJti() throws Exception {

        String first = OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, TOKEN_EP, privateKey, KID, true);
        String second = OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, TOKEN_EP, privateKey, KID, true);

        assertNotEquals(SignedJWT.parse(first).getJWTClaimsSet().getJWTID(),
                SignedJWT.parse(second).getJWTClaimsSet().getJWTID());
    }

    @Test(expectedExceptions = OAuthSystemException.class)
    public void testClientAssertionRejectsPlainHttpTokenEndpoint() throws Exception {

        OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, HTTP_TOKEN_EP, privateKey, KID, true);
    }

    @Test(expectedExceptions = OAuthSystemException.class)
    public void testClientAssertionRequiresClientId() throws Exception {

        OIDCClientAuthenticationUtil.buildClientAssertion(null, TOKEN_EP, privateKey, KID, true);
    }

    @Test
    public void testMutualTlsSendsOnlyClientId() throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD,
                OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH);

        OAuthClientRequest request = build(props, TOKEN_EP);

        assertNull(request.getHeader("Authorization"));
        Map<String, String> body = parseBody(request.getBody());
        assertEquals(body.get("client_id"), CLIENT_ID);
        assertFalse(body.containsKey("client_secret"));
        assertFalse(body.containsKey(OIDCClientAuthenticationUtil.CLIENT_ASSERTION));
    }

    @Test(expectedExceptions = OAuthSystemException.class)
    public void testMutualTlsRejectsPlainHttpTokenEndpoint() throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD,
                OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH);
        build(props, HTTP_TOKEN_EP);
    }

    @DataProvider
    public Object[][] nonMutualTlsMethods() {

        return new Object[][]{{null}, {OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC},
                {OIDCClientAuthenticationUtil.CLIENT_SECRET_POST}, {OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT}};
    }

    @Test(dataProvider = "nonMutualTlsMethods")
    public void testHttpClientPresentsNoCertificate(String method) throws Exception {

        Map<String, String> props = baseProps();
        if (method != null) {
            props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method);
        }
        assertNull(keyManagersOf(OIDCClientAuthenticationUtil.createHttpClient(props, TENANT)));
    }

    @Test(dataProvider = "nonMutualTlsMethods")
    public void testUserInfoKeepsJvmDefaults(String method) throws Exception {

        Map<String, String> props = baseProps();
        if (method != null) {
            props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method);
        }
        assertNull(OIDCClientAuthenticationUtil.createUserInfoSocketFactory(props, TENANT));
    }

    @Test
    public void testUserInfoPresentsTenantCertificateForMutualTls() throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD,
                OIDCClientAuthenticationUtil.TLS_CLIENT_AUTH);
        // The tenant key needs a running server, so stand in for the token request's client: the user info request
        // must use the same one.
        CustomURLConnectionClient tokenRequestClient = new CustomURLConnectionClient(
                OIDCClientAuthenticationUtil.getKeyManagers(privateKey, certificate));
        try (MockedStatic<OIDCClientAuthenticationUtil> util = Mockito.mockStatic(OIDCClientAuthenticationUtil.class,
                Mockito.CALLS_REAL_METHODS)) {
            util.when(() -> OIDCClientAuthenticationUtil.createHttpClient(props, TENANT))
                    .thenReturn(tokenRequestClient);

            // Loading the tenant key for real fails here, so a factory means it came from that client.
            assertNotNull(OIDCClientAuthenticationUtil.createUserInfoSocketFactory(props, TENANT));
        }
    }

    @Test
    public void testKeyManagersHoldOnlyTheClientCertificate() throws Exception {

        KeyManager[] keyManagers = OIDCClientAuthenticationUtil.getKeyManagers(privateKey, certificate);

        X509KeyManager keyManager = (X509KeyManager) keyManagers[0];
        String alias = keyManager.chooseClientAlias(new String[]{"RSA"}, null, null);
        assertNotNull(alias);
        assertEquals(keyManager.getCertificateChain(alias)[0], certificate);
        assertEquals(keyManager.getPrivateKey(alias), privateKey);
    }

    private static Map<String, String> settings(String method, String clientId, String clientSecret,
                                                String tokenEndpoint) {

        Map<String, String> props = new HashMap<>();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method);
        props.put(OIDCAuthenticatorConstants.CLIENT_ID, clientId);
        props.put(OIDCAuthenticatorConstants.CLIENT_SECRET, clientSecret);
        props.put(OIDCAuthenticatorConstants.OAUTH2_TOKEN_URL, tokenEndpoint);
        return props;
    }

    private Map<String, String> baseProps() {

        Map<String, String> props = new HashMap<>();
        props.put(OIDCAuthenticatorConstants.CLIENT_ID, CLIENT_ID);
        props.put(OIDCAuthenticatorConstants.CLIENT_SECRET, CLIENT_SECRET);
        return props;
    }

    private OAuthClientRequest build(Map<String, String> props, String tokenEndpoint) throws Exception {

        OAuthClientRequest.TokenRequestBuilder builder = OAuthClientRequest.tokenLocation(tokenEndpoint)
                .setGrantType(GrantType.AUTHORIZATION_CODE).setCode("code").setRedirectURI("https://rp/cb");
        return OIDCClientAuthenticationUtil.buildTokenRequest(builder, props, tokenEndpoint, TENANT);
    }

    private static KeyManager[] keyManagersOf(CustomURLConnectionClient client) throws Exception {

        Field field = CustomURLConnectionClient.class.getDeclaredField("keyManagers");
        field.setAccessible(true);
        return (KeyManager[]) field.get(client);
    }

    private static Map<String, String> parseBody(String body) throws Exception {

        Map<String, String> params = new HashMap<>();
        for (String pair : body.split("&")) {
            String[] kv = pair.split("=", 2);
            params.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8.name()),
                    kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8.name()) : "");
        }
        return params;
    }
}
