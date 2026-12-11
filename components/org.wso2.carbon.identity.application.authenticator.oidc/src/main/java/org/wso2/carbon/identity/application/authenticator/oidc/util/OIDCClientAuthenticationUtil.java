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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.apache.commons.codec.binary.Base64;
import org.apache.commons.lang.StringUtils;
import org.apache.oltu.oauth2.client.request.OAuthClientRequest;
import org.apache.oltu.oauth2.common.OAuth;
import org.apache.oltu.oauth2.common.exception.OAuthSystemException;
import org.wso2.carbon.identity.application.authenticator.oidc.CustomURLConnectionClient;
import org.wso2.carbon.identity.application.authenticator.oidc.OIDCAuthenticatorConstants;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;

/**
 * Applies the client authentication method of a federated OIDC connection to its token request.
 * Supports client_secret_basic, client_secret_post, private_key_jwt (OIDC Core 1.0 section 9, RFC 7523) and mutual
 * TLS (tls_client_auth and self_signed_tls_client_auth, RFC 8705 section 2).
 */
public class OIDCClientAuthenticationUtil {

    public static final String CLIENT_SECRET_BASIC = "client_secret_basic";
    public static final String CLIENT_SECRET_POST = "client_secret_post";
    public static final String PRIVATE_KEY_JWT = "private_key_jwt";
    public static final String TLS_CLIENT_AUTH = "tls_client_auth";
    public static final String SELF_SIGNED_TLS_CLIENT_AUTH = "self_signed_tls_client_auth";
    public static final Set<String> SUPPORTED_CLIENT_AUTHENTICATION_METHODS = Collections.unmodifiableSet(
            new LinkedHashSet<>(Arrays.asList(CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, PRIVATE_KEY_JWT,
                    TLS_CLIENT_AUTH, SELF_SIGNED_TLS_CLIENT_AUTH)));

    public static final String CLIENT_ASSERTION_TYPE = "client_assertion_type";
    public static final String CLIENT_ASSERTION = "client_assertion";
    public static final String CLIENT_ASSERTION_TYPE_JWT_BEARER =
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    public static final long CLIENT_ASSERTION_VALIDITY_MILLIS = 300_000L;

    private OIDCClientAuthenticationUtil() {

    }

    /**
     * Returns the client authentication method of a connection. When ClientAuthenticationMethod is not set, the
     * existing IsBasicAuthEnabled property decides between client_secret_basic and client_secret_post, so existing
     * connections keep their behaviour.
     *
     * @param authenticatorProperties Connection properties.
     * @return Client authentication method.
     */
    public static String getClientAuthenticationMethod(Map<String, String> authenticatorProperties) {

        String method = authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD);
        if (StringUtils.isNotBlank(method)) {
            return method.trim();
        }
        return Boolean.parseBoolean(authenticatorProperties.get(OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED))
                ? CLIENT_SECRET_BASIC : CLIENT_SECRET_POST;
    }

    /**
     * Checks the client authentication settings of a connection before it is saved. A connection that doesn't set
     * ClientAuthenticationMethod uses the IsBasicAuthEnabled behaviour and isn't checked, so existing connections can
     * still be saved as they are.
     *
     * @param authenticatorProperties Connection properties.
     * @return Why the settings are invalid, or null if they are valid.
     */
    public static String validateClientAuthentication(Map<String, String> authenticatorProperties) {

        String method = authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD);
        if (StringUtils.isBlank(method)) {
            return null;
        }
        method = method.trim();
        if (!SUPPORTED_CLIENT_AUTHENTICATION_METHODS.contains(method)) {
            return "Unsupported client authentication method: " + method + ". Supported methods: "
                    + String.join(", ", SUPPORTED_CLIENT_AUTHENTICATION_METHODS) + ".";
        }
        String clientId = authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_ID);
        if (CLIENT_SECRET_BASIC.equals(method) || CLIENT_SECRET_POST.equals(method)) {
            if (StringUtils.isBlank(clientId) || StringUtils.isBlank(
                    authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_SECRET))) {
                return "Client ID and client secret are required for " + method + ".";
            }
            return null;
        }
        if (StringUtils.isBlank(clientId)) {
            return "Client ID is required for " + method + ".";
        }
        if (!isHttps(authenticatorProperties.get(OIDCAuthenticatorConstants.OAUTH2_TOKEN_URL))) {
            return method + " requires an https token endpoint.";
        }
        return null;
    }

    /**
     * Returns the debug message for a token request. The two secret methods keep the messages they had before
     * ClientAuthenticationMethod existed.
     *
     * @param method        Client authentication method.
     * @param tokenEndpoint Token endpoint the request is sent to.
     * @return Debug message.
     */
    public static String getClientAuthenticationLogMessage(String method, String tokenEndpoint) {

        switch (method) {
            case CLIENT_SECRET_BASIC:
                return "Authenticating to token endpoint: " + tokenEndpoint + " with HTTP basic authentication scheme.";
            case CLIENT_SECRET_POST:
                return "Authenticating to token endpoint: " + tokenEndpoint + " including client credentials in "
                        + "request body.";
            default:
                return "Authenticating to token endpoint: " + tokenEndpoint + " with " + method
                        + " client authentication.";
        }
    }

    /**
     * Adds client authentication to a token request and builds it.
     *
     * @param tokenRequestBuilder     Builder that already holds the grant parameters.
     * @param authenticatorProperties Connection properties.
     * @param tokenEndpoint           Token endpoint the request is sent to.
     * @param tenantDomain            Tenant whose key signs the client assertion.
     * @return Token request.
     * @throws OAuthSystemException If the method is not supported or client authentication cannot be applied.
     */
    public static OAuthClientRequest buildTokenRequest(OAuthClientRequest.TokenRequestBuilder tokenRequestBuilder,
                                                       Map<String, String> authenticatorProperties,
                                                       String tokenEndpoint, String tenantDomain)
            throws OAuthSystemException {

        String clientId = authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_ID);
        String clientSecret = authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_SECRET);
        String method = getClientAuthenticationMethod(authenticatorProperties);
        boolean methodConfigured = StringUtils.isNotBlank(
                authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD));
        switch (method) {
            case CLIENT_SECRET_BASIC:
                if (methodConfigured) {
                    requireClientCredentials(clientId, clientSecret, method);
                }
                OAuthClientRequest request = tokenRequestBuilder.buildBodyMessage();
                String base64EncodedCredential = new String(Base64.encodeBase64((clientId + ":" +
                        clientSecret).getBytes()));
                request.addHeader(OAuth.HeaderType.AUTHORIZATION, "Basic " + base64EncodedCredential);
                return request;
            case CLIENT_SECRET_POST:
                if (methodConfigured) {
                    requireClientCredentials(clientId, clientSecret, method);
                }
                return tokenRequestBuilder.setClientId(clientId).setClientSecret(clientSecret).buildBodyMessage();
            case PRIVATE_KEY_JWT:
                return tokenRequestBuilder
                        .setParameter(CLIENT_ASSERTION_TYPE, CLIENT_ASSERTION_TYPE_JWT_BEARER)
                        .setParameter(CLIENT_ASSERTION, buildClientAssertion(clientId, tokenEndpoint, tenantDomain))
                        .buildBodyMessage();
            case TLS_CLIENT_AUTH:
            case SELF_SIGNED_TLS_CLIENT_AUTH:
                // The TLS client certificate authenticates the client (see createHttpClient). The request only
                // identifies it.
                if (StringUtils.isBlank(clientId)) {
                    throw new OAuthSystemException("Client ID is required for " + method + ".");
                }
                requireHttps(tokenEndpoint, method);
                return tokenRequestBuilder.setClientId(clientId).buildBodyMessage();
            default:
                throw new OAuthSystemException("Unsupported client authentication method: " + method);
        }
    }

    /**
     * Creates the HTTP client for the token request. For tls_client_auth and self_signed_tls_client_auth it presents
     * the tenant key and certificate, for this request only. For every other method it never presents a client
     * certificate, so a JVM-wide key store can't add a second authentication method to the request.
     *
     * @param authenticatorProperties Connection properties.
     * @param tenantDomain            Tenant whose key is the TLS client key.
     * @return HTTP client for the token request.
     * @throws OAuthSystemException If the tenant key and certificate cannot be loaded.
     */
    public static CustomURLConnectionClient createHttpClient(Map<String, String> authenticatorProperties,
                                                             String tenantDomain) throws OAuthSystemException {

        String method = getClientAuthenticationMethod(authenticatorProperties);
        if (!TLS_CLIENT_AUTH.equals(method) && !SELF_SIGNED_TLS_CLIENT_AUTH.equals(method)) {
            return new CustomURLConnectionClient();
        }
        try {
            int tenantId = IdentityTenantUtil.getTenantId(tenantDomain);
            PrivateKey privateKey = (PrivateKey) OAuth2Util.getPrivateKey(tenantDomain, tenantId);
            Certificate certificate = OAuth2Util.getCertificate(tenantDomain, tenantId);
            return new CustomURLConnectionClient(getKeyManagers(privateKey, certificate));
        } catch (IdentityOAuth2Exception e) {
            throw new OAuthSystemException("Error while loading the key of tenant: " + tenantDomain, e);
        }
    }

    /**
     * Returns key managers that hold only the given key and certificate, for a TLS client certificate.
     *
     * @param privateKey  TLS client private key.
     * @param certificate TLS client certificate.
     * @return Key managers.
     * @throws OAuthSystemException If the key managers cannot be created.
     */
    public static KeyManager[] getKeyManagers(PrivateKey privateKey, Certificate certificate)
            throws OAuthSystemException {

        try {
            char[] password = UUID.randomUUID().toString().toCharArray();
            KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            keyStore.load(null, null);
            keyStore.setKeyEntry("client", privateKey, password, new Certificate[]{certificate});
            KeyManagerFactory keyManagerFactory =
                    KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagerFactory.init(keyStore, password);
            return keyManagerFactory.getKeyManagers();
        } catch (GeneralSecurityException | IOException e) {
            throw new OAuthSystemException("Error while creating the TLS client key managers.", e);
        }
    }

    private static String buildClientAssertion(String clientId, String tokenEndpoint, String tenantDomain)
            throws OAuthSystemException {

        try {
            int tenantId = IdentityTenantUtil.getTenantId(tenantDomain);
            PrivateKey privateKey = (PrivateKey) OAuth2Util.getPrivateKey(tenantDomain, tenantId);
            Certificate certificate = OAuth2Util.getCertificate(tenantDomain, tenantId);
            String kid = OAuth2Util.getKID(certificate, JWSAlgorithm.RS256, tenantDomain);
            return buildClientAssertion(clientId, tokenEndpoint, privateKey, kid);
        } catch (IdentityOAuth2Exception e) {
            throw new OAuthSystemException("Error while loading the key of tenant: " + tenantDomain, e);
        }
    }

    /**
     * Builds a private_key_jwt client assertion: iss and sub are the client ID and aud is the token endpoint
     * (OIDC Core 1.0 section 9), signed with RS256. The kid matches the key published at the tenant /oauth2/jwks.
     *
     * @param clientId      Client ID at the external provider.
     * @param tokenEndpoint Token endpoint of the external provider. Must be https.
     * @param privateKey    Signing key.
     * @param kid           Key ID of the signing key.
     * @return Serialized, signed client assertion.
     * @throws OAuthSystemException If the input is invalid or signing fails.
     */
    public static String buildClientAssertion(String clientId, String tokenEndpoint, PrivateKey privateKey,
                                              String kid) throws OAuthSystemException {

        if (StringUtils.isBlank(clientId)) {
            throw new OAuthSystemException("Client ID is required for private_key_jwt.");
        }
        requireHttps(tokenEndpoint, PRIVATE_KEY_JWT);
        long now = System.currentTimeMillis();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(clientId)
                .subject(clientId)
                .audience(Collections.singletonList(tokenEndpoint))
                .jwtID(UUID.randomUUID().toString())
                .issueTime(new Date(now))
                .expirationTime(new Date(now + CLIENT_ASSERTION_VALIDITY_MILLIS))
                .build();
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(), claims);
            jwt.sign(new RSASSASigner(privateKey));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new OAuthSystemException("Error while signing the client assertion.", e);
        }
    }

    /**
     * The secret methods need both the client ID and the client secret. Checked only when ClientAuthenticationMethod
     * is set: a connection that relies on IsBasicAuthEnabled keeps its old behaviour, where client_secret_post with
     * no secret sends only client_id (empty body parameters are dropped), which providers that allow public clients
     * accept.
     */
    private static void requireClientCredentials(String clientId, String clientSecret, String method)
            throws OAuthSystemException {

        if (StringUtils.isBlank(clientId) || StringUtils.isBlank(clientSecret)) {
            throw new OAuthSystemException("Client ID and client secret are required for " + method + ".");
        }
    }

    private static void requireHttps(String tokenEndpoint, String method) throws OAuthSystemException {

        if (!isHttps(tokenEndpoint)) {
            throw new OAuthSystemException(method + " requires an https token endpoint.");
        }
    }

    private static boolean isHttps(String url) {

        return StringUtils.isNotBlank(url) && url.toLowerCase(Locale.ENGLISH).startsWith("https://");
    }
}
