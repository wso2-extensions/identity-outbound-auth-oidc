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
import org.apache.oltu.oauth2.common.message.types.GrantType;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authenticator.oidc.CustomURLConnectionClient;
import org.wso2.carbon.identity.application.authenticator.oidc.OIDCAuthenticatorConstants;
import org.wso2.carbon.identity.application.authenticator.oidc.util.OIDCClientAuthenticationUtil.ClientAuthenticationMethod;
import org.wso2.carbon.identity.application.authenticator.oidc.util.OIDCClientAuthenticationUtil.OIDCClientAuthenticationException;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import javax.net.ssl.KeyManager;
import javax.net.ssl.X509KeyManager;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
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
    private static final String TENANT = "carbon.super";
    private static final String KID = "test-kid";

    private KeyPair keyPair;
    private PrivateKey tlsKey;
    private Certificate tlsCertificate;

    @BeforeClass
    public void setUpClass() throws Exception {

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();

        // A real self-signed certificate for the mutual TLS tests. The JDK has no public certificate builder.
        File keyStoreFile = File.createTempFile("mtls", ".p12");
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
        tlsKey = (PrivateKey) keyStore.getKey("client", "changeit".toCharArray());
        tlsCertificate = keyStore.getCertificate("client");
    }

    @BeforeMethod
    public void setUp() {

        OIDCClientAuthenticationUtil.setSigningKeyResolver(tenantDomain ->
                new OIDCClientAuthenticationUtil.SigningKey(keyPair.getPrivate(), KID));
        OIDCClientAuthenticationUtil.setClientCertificateResolver(tenantDomain ->
                new OIDCClientAuthenticationUtil.ClientCertificate(tlsKey, new Certificate[]{tlsCertificate}));
    }

    @Test
    public void testResolveMethodFallsBackToBasicAuthFlag() throws Exception {

        Map<String, String> props = new HashMap<>();
        assertEquals(OIDCClientAuthenticationUtil.resolveMethod(props), ClientAuthenticationMethod.CLIENT_SECRET_POST);
        props.put(OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED, "true");
        assertEquals(OIDCClientAuthenticationUtil.resolveMethod(props),
                ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        // The explicit method wins over the existing flag.
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, "private_key_jwt");
        assertEquals(OIDCClientAuthenticationUtil.resolveMethod(props), ClientAuthenticationMethod.PRIVATE_KEY_JWT);
    }

    @Test(expectedExceptions = OIDCClientAuthenticationException.class)
    public void testResolveMethodRejectsUnknownValue() throws Exception {

        OIDCClientAuthenticationUtil.resolveMethod(Collections.singletonMap(
                OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, "client_secret_jwt"));
    }

    @Test
    public void testClientSecretBasic() throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED, "true");

        OAuthClientRequest request = build(props);

        String expected = Base64.getEncoder().encodeToString(
                (CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
        assertEquals(request.getHeader("Authorization"), "Basic " + expected);
        Map<String, String> body = parseBody(request.getBody());
        assertFalse(body.containsKey("client_id"));
        assertFalse(body.containsKey("client_secret"));
    }

    @Test
    public void testClientSecretPost() throws Exception {

        OAuthClientRequest request = build(baseProps());

        assertNull(request.getHeader("Authorization"));
        Map<String, String> body = parseBody(request.getBody());
        assertEquals(body.get("client_id"), CLIENT_ID);
        assertEquals(body.get("client_secret"), CLIENT_SECRET);
    }

    @Test
    public void testPrivateKeyJwt() throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, "private_key_jwt");

        OAuthClientRequest request = build(props);

        assertNull(request.getHeader("Authorization"));
        Map<String, String> body = parseBody(request.getBody());
        assertFalse(body.containsKey("client_secret"));
        assertEquals(body.get("grant_type"), "authorization_code");
        assertEquals(body.get("code"), "code");
        assertEquals(body.get(OIDCClientAuthenticationUtil.CLIENT_ASSERTION_TYPE),
                OIDCClientAuthenticationUtil.CLIENT_ASSERTION_TYPE_JWT_BEARER);

        SignedJWT jwt = SignedJWT.parse(body.get(OIDCClientAuthenticationUtil.CLIENT_ASSERTION));
        assertTrue(jwt.verify(new RSASSAVerifier((RSAPublicKey) keyPair.getPublic())));
        assertEquals(jwt.getHeader().getAlgorithm(), JWSAlgorithm.RS256);
        assertEquals(jwt.getHeader().getKeyID(), KID);
        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        assertEquals(claims.getIssuer(), CLIENT_ID);
        assertEquals(claims.getSubject(), CLIENT_ID);
        assertEquals(claims.getAudience(), Collections.singletonList(TOKEN_EP));
        assertTrue(claims.getJWTID() != null && !claims.getJWTID().isEmpty());
        assertEquals(claims.getExpirationTime().getTime() - claims.getIssueTime().getTime(),
                OIDCClientAuthenticationUtil.CLIENT_ASSERTION_VALIDITY_MILLIS);
    }

    @Test
    public void testPrivateKeyJwtUsesFreshJti() throws Exception {

        String first = OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, TOKEN_EP, TENANT);
        String second = OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, TOKEN_EP, TENANT);

        assertFalse(SignedJWT.parse(first).getJWTClaimsSet().getJWTID()
                .equals(SignedJWT.parse(second).getJWTClaimsSet().getJWTID()));
    }

    @Test(expectedExceptions = OIDCClientAuthenticationException.class)
    public void testPrivateKeyJwtRejectsPlainHttpTokenEndpoint() throws Exception {

        OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, "http://op.example.com/oauth2/token", TENANT);
    }

    @Test(expectedExceptions = OIDCClientAuthenticationException.class)
    public void testPrivateKeyJwtRequiresClientId() throws Exception {

        OIDCClientAuthenticationUtil.buildClientAssertion(null, TOKEN_EP, TENANT);
    }

    @Test(expectedExceptions = OIDCClientAuthenticationException.class)
    public void testPrivateKeyJwtFailsWhenTenantKeyUnavailable() throws Exception {

        OIDCClientAuthenticationUtil.setSigningKeyResolver(tenantDomain -> {
            throw new org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception("no key");
        });
        OIDCClientAuthenticationUtil.buildClientAssertion(CLIENT_ID, TOKEN_EP, TENANT);
    }

    @DataProvider
    public Object[][] mutualTlsMethods() {

        return new Object[][]{{"tls_client_auth"}, {"self_signed_tls_client_auth"}};
    }

    @Test(dataProvider = "mutualTlsMethods")
    public void testMutualTlsSendsOnlyClientId(String method) throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method);

        OAuthClientRequest request = build(props);

        assertNull(request.getHeader("Authorization"));
        Map<String, String> body = parseBody(request.getBody());
        assertEquals(body.get("client_id"), CLIENT_ID);
        assertFalse(body.containsKey("client_secret"));
        assertFalse(body.containsKey(OIDCClientAuthenticationUtil.CLIENT_ASSERTION));
        assertTrue(ClientAuthenticationMethod.fromValue(method).isMutualTls());
    }

    @Test(dataProvider = "mutualTlsMethods", expectedExceptions = OIDCClientAuthenticationException.class)
    public void testMutualTlsRejectsPlainHttpTokenEndpoint(String method) throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method);
        OAuthClientRequest.TokenRequestBuilder builder = OAuthClientRequest.tokenLocation("http://op.example.com/t")
                .setGrantType(GrantType.AUTHORIZATION_CODE).setCode("code").setRedirectURI("https://rp/cb");
        OIDCClientAuthenticationUtil.buildTokenRequest(builder, props, "http://op.example.com/t", TENANT);
    }

    @DataProvider
    public Object[][] nonMutualTlsMethods() {

        return new Object[][]{{null}, {"client_secret_basic"}, {"client_secret_post"}, {"private_key_jwt"}};
    }

    @Test(dataProvider = "nonMutualTlsMethods")
    public void testHttpClientPresentsNoCertificate(String method) throws Exception {

        Map<String, String> props = baseProps();
        if (method != null) {
            props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method);
        }
        // The tenant certificate is available, but must not be used for these methods.
        assertNull(keyManagersOf(OIDCClientAuthenticationUtil.createHttpClient(props, TENANT)));
    }

    @Test(dataProvider = "mutualTlsMethods")
    public void testHttpClientPresentsTenantCertificate(String method) throws Exception {

        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, method);

        KeyManager[] keyManagers = keyManagersOf(OIDCClientAuthenticationUtil.createHttpClient(props, TENANT));

        assertNotNull(keyManagers);
        X509KeyManager keyManager = (X509KeyManager) keyManagers[0];
        String alias = keyManager.chooseClientAlias(new String[]{"RSA"}, null, null);
        assertNotNull(alias);
        assertEquals(keyManager.getCertificateChain(alias)[0], tlsCertificate);
        assertEquals(keyManager.getPrivateKey(alias), tlsKey);
    }

    @Test(expectedExceptions = OIDCClientAuthenticationException.class)
    public void testHttpClientFailsWhenTenantCertificateUnavailable() throws Exception {

        OIDCClientAuthenticationUtil.setClientCertificateResolver(tenantDomain -> {
            throw new org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception("no key");
        });
        Map<String, String> props = baseProps();
        props.put(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD, "tls_client_auth");
        OIDCClientAuthenticationUtil.createHttpClient(props, TENANT);
    }

    private static KeyManager[] keyManagersOf(CustomURLConnectionClient client) throws Exception {

        Field field = CustomURLConnectionClient.class.getDeclaredField("keyManagers");
        field.setAccessible(true);
        return (KeyManager[]) field.get(client);
    }

    private Map<String, String> baseProps() {

        Map<String, String> props = new HashMap<>();
        props.put(OIDCAuthenticatorConstants.CLIENT_ID, CLIENT_ID);
        props.put(OIDCAuthenticatorConstants.CLIENT_SECRET, CLIENT_SECRET);
        return props;
    }

    private OAuthClientRequest build(Map<String, String> props) throws Exception {

        OAuthClientRequest.TokenRequestBuilder builder = OAuthClientRequest.tokenLocation(TOKEN_EP)
                .setGrantType(GrantType.AUTHORIZATION_CODE).setCode("code").setRedirectURI("https://rp/cb");
        return OIDCClientAuthenticationUtil.buildTokenRequest(builder, props, TOKEN_EP, TENANT);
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
