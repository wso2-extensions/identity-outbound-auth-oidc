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
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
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
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import javax.net.ssl.KeyManagerFactory;

/**
 * Applies the client authentication method of a federated OIDC connection to its token request.
 * Supports client_secret_basic, client_secret_post, private_key_jwt (OIDC Core 1.0 section 9, RFC 7523) and mutual
 * TLS (tls_client_auth and self_signed_tls_client_auth, RFC 8705 section 2).
 */
public class OIDCClientAuthenticationUtil {

    private static final Log LOG = LogFactory.getLog(OIDCClientAuthenticationUtil.class);

    public static final String CLIENT_ASSERTION_TYPE = "client_assertion_type";
    public static final String CLIENT_ASSERTION = "client_assertion";
    public static final String CLIENT_ASSERTION_TYPE_JWT_BEARER =
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    static final long CLIENT_ASSERTION_VALIDITY_MILLIS = 300_000L;

    // Signs with the tenant key, whose public key the tenant /oauth2/jwks endpoint publishes for RS256.
    private static SigningKeyResolver signingKeyResolver = tenantDomain -> {
        int tenantId = IdentityTenantUtil.getTenantId(tenantDomain);
        Key key = OAuth2Util.getPrivateKey(tenantDomain, tenantId);
        Certificate certificate = OAuth2Util.getCertificate(tenantDomain, tenantId);
        return new SigningKey((PrivateKey) key, OAuth2Util.getKID(certificate, JWSAlgorithm.RS256, tenantDomain));
    };

    // Presents the same tenant key and certificate as the TLS client certificate for mutual TLS.
    private static ClientCertificateResolver clientCertificateResolver = tenantDomain -> {
        int tenantId = IdentityTenantUtil.getTenantId(tenantDomain);
        Key key = OAuth2Util.getPrivateKey(tenantDomain, tenantId);
        Certificate certificate = OAuth2Util.getCertificate(tenantDomain, tenantId);
        return new ClientCertificate((PrivateKey) key, new Certificate[]{certificate});
    };

    private OIDCClientAuthenticationUtil() {

    }

    /**
     * Client authentication methods for the federated token endpoint.
     */
    public enum ClientAuthenticationMethod {

        CLIENT_SECRET_BASIC("client_secret_basic"),
        CLIENT_SECRET_POST("client_secret_post"),
        PRIVATE_KEY_JWT("private_key_jwt"),
        TLS_CLIENT_AUTH("tls_client_auth"),
        SELF_SIGNED_TLS_CLIENT_AUTH("self_signed_tls_client_auth");

        private final String value;

        ClientAuthenticationMethod(String value) {

            this.value = value;
        }

        public String getValue() {

            return value;
        }

        /**
         * Whether the client proves possession of its key in the TLS handshake (RFC 8705) rather than in the request.
         */
        public boolean isMutualTls() {

            return this == TLS_CLIENT_AUTH || this == SELF_SIGNED_TLS_CLIENT_AUTH;
        }

        public static ClientAuthenticationMethod fromValue(String value) {

            for (ClientAuthenticationMethod method : values()) {
                if (method.value.equals(value)) {
                    return method;
                }
            }
            return null;
        }
    }

    /**
     * Resolves the client authentication method of a connection. When ClientAuthenticationMethod is not set, the
     * existing IsBasicAuthEnabled property decides between client_secret_basic and client_secret_post, so existing
     * connections keep their behaviour.
     *
     * @param authenticatorProperties Connection properties.
     * @return Client authentication method.
     * @throws OIDCClientAuthenticationException If the configured method is not supported.
     */
    public static ClientAuthenticationMethod resolveMethod(Map<String, String> authenticatorProperties)
            throws OIDCClientAuthenticationException {

        String configured = authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD);
        if (StringUtils.isBlank(configured)) {
            return Boolean.parseBoolean(authenticatorProperties.get(OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED))
                    ? ClientAuthenticationMethod.CLIENT_SECRET_BASIC : ClientAuthenticationMethod.CLIENT_SECRET_POST;
        }
        ClientAuthenticationMethod method = ClientAuthenticationMethod.fromValue(configured.trim());
        if (method == null) {
            throw new OIDCClientAuthenticationException("Unsupported client authentication method: " + configured);
        }
        return method;
    }

    /**
     * Adds client authentication to a token request and builds it.
     *
     * @param tokenRequestBuilder     Builder that already holds the grant parameters.
     * @param authenticatorProperties Connection properties.
     * @param tokenEndpoint           Token endpoint the request is sent to.
     * @param tenantDomain            Tenant whose key signs the client assertion.
     * @return Token request.
     * @throws OAuthSystemException              If the request cannot be built.
     * @throws OIDCClientAuthenticationException If client authentication cannot be applied.
     */
    public static OAuthClientRequest buildTokenRequest(OAuthClientRequest.TokenRequestBuilder tokenRequestBuilder,
                                                       Map<String, String> authenticatorProperties,
                                                       String tokenEndpoint, String tenantDomain)
            throws OAuthSystemException, OIDCClientAuthenticationException {

        ClientAuthenticationMethod method = resolveMethod(authenticatorProperties);
        String clientId = authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_ID);
        if (LOG.isDebugEnabled()) {
            LOG.debug("Authenticating to token endpoint: " + tokenEndpoint + " with client authentication " +
                    "method: " + method.getValue());
        }

        switch (method) {
            case CLIENT_SECRET_BASIC:
                OAuthClientRequest request = tokenRequestBuilder.buildBodyMessage();
                String clientSecret = authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_SECRET);
                String base64EncodedCredential = new String(Base64.encodeBase64((clientId + ":" +
                        clientSecret).getBytes()));
                request.addHeader(OAuth.HeaderType.AUTHORIZATION, "Basic " + base64EncodedCredential);
                return request;
            case PRIVATE_KEY_JWT:
                return tokenRequestBuilder
                        .setParameter(CLIENT_ASSERTION_TYPE, CLIENT_ASSERTION_TYPE_JWT_BEARER)
                        .setParameter(CLIENT_ASSERTION, buildClientAssertion(clientId, tokenEndpoint, tenantDomain))
                        .buildBodyMessage();
            case TLS_CLIENT_AUTH:
            case SELF_SIGNED_TLS_CLIENT_AUTH:
                // The TLS client certificate authenticates the client (see createHttpClient). The request only
                // identifies it, with no secret or assertion.
                if (StringUtils.isBlank(clientId)) {
                    throw new OIDCClientAuthenticationException("Client ID is required for " + method.getValue());
                }
                requireHttps(tokenEndpoint, method);
                return tokenRequestBuilder.setClientId(clientId).buildBodyMessage();
            case CLIENT_SECRET_POST:
            default:
                return tokenRequestBuilder
                        .setClientId(clientId)
                        .setClientSecret(authenticatorProperties.get(OIDCAuthenticatorConstants.CLIENT_SECRET))
                        .buildBodyMessage();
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
     * @throws OIDCClientAuthenticationException If the method is not supported or the tenant key cannot be loaded.
     */
    public static CustomURLConnectionClient createHttpClient(Map<String, String> authenticatorProperties,
                                                             String tenantDomain)
            throws OIDCClientAuthenticationException {

        ClientAuthenticationMethod method = resolveMethod(authenticatorProperties);
        if (!method.isMutualTls()) {
            return new CustomURLConnectionClient();
        }
        try {
            ClientCertificate clientCertificate = clientCertificateResolver.resolve(tenantDomain);
            // A key store with only this entry, so the key manager has nothing else to choose from.
            char[] password = UUID.randomUUID().toString().toCharArray();
            KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            keyStore.load(null, null);
            keyStore.setKeyEntry("client", clientCertificate.privateKey, password, clientCertificate.chain);
            KeyManagerFactory keyManagerFactory =
                    KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagerFactory.init(keyStore, password);
            if (LOG.isDebugEnabled()) {
                LOG.debug("Presenting the TLS client certificate of tenant: " + tenantDomain + " for " +
                        method.getValue());
            }
            return new CustomURLConnectionClient(keyManagerFactory.getKeyManagers());
        } catch (IdentityOAuth2Exception | GeneralSecurityException | IOException | ClassCastException e) {
            throw new OIDCClientAuthenticationException("Error while loading the TLS client certificate for " +
                    "tenant: " + tenantDomain, e);
        }
    }

    /**
     * Builds the private_key_jwt client assertion: iss and sub are the client ID, aud is the token endpoint
     * (OIDC Core 1.0 section 9), signed with RS256 by the tenant key.
     */
    static String buildClientAssertion(String clientId, String tokenEndpoint, String tenantDomain)
            throws OIDCClientAuthenticationException {

        if (StringUtils.isBlank(clientId)) {
            throw new OIDCClientAuthenticationException("Client ID is required for private_key_jwt.");
        }
        requireHttps(tokenEndpoint, ClientAuthenticationMethod.PRIVATE_KEY_JWT);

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
            SigningKey signingKey = signingKeyResolver.resolve(tenantDomain);
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.kid).build(),
                    claims);
            jwt.sign(new RSASSASigner(signingKey.privateKey));
            if (LOG.isDebugEnabled()) {
                LOG.debug("Built client assertion with kid: " + signingKey.kid + " and jti: " + claims.getJWTID());
            }
            return jwt.serialize();
        } catch (IdentityOAuth2Exception | JOSEException | ClassCastException e) {
            throw new OIDCClientAuthenticationException("Error while signing the client assertion for tenant: " +
                    tenantDomain, e);
        }
    }

    private static void requireHttps(String tokenEndpoint, ClientAuthenticationMethod method)
            throws OIDCClientAuthenticationException {

        if (StringUtils.isBlank(tokenEndpoint) || !tokenEndpoint.toLowerCase(Locale.ENGLISH).startsWith("https://")) {
            throw new OIDCClientAuthenticationException(method.getValue() + " requires an https token endpoint.");
        }
    }

    /**
     * Resolves the tenant's signing key. Replaceable in tests, where OAuth2Util cannot be used.
     */
    @FunctionalInterface
    interface SigningKeyResolver {

        SigningKey resolve(String tenantDomain) throws IdentityOAuth2Exception;
    }

    /**
     * Private key and the key ID published for it.
     */
    static final class SigningKey {

        private final PrivateKey privateKey;
        private final String kid;

        SigningKey(PrivateKey privateKey, String kid) {

            this.privateKey = privateKey;
            this.kid = kid;
        }
    }

    static void setSigningKeyResolver(SigningKeyResolver resolver) {

        signingKeyResolver = resolver;
    }

    /**
     * Resolves the tenant's TLS client key and certificate chain. Replaceable in tests, where OAuth2Util cannot be
     * used.
     */
    @FunctionalInterface
    interface ClientCertificateResolver {

        ClientCertificate resolve(String tenantDomain) throws IdentityOAuth2Exception;
    }

    /**
     * TLS client private key and certificate chain.
     */
    static final class ClientCertificate {

        private final PrivateKey privateKey;
        private final Certificate[] chain;

        ClientCertificate(PrivateKey privateKey, Certificate[] chain) {

            this.privateKey = privateKey;
            this.chain = chain;
        }
    }

    static void setClientCertificateResolver(ClientCertificateResolver resolver) {

        clientCertificateResolver = resolver;
    }

    /**
     * Raised when client authentication cannot be applied to a token request.
     */
    public static class OIDCClientAuthenticationException extends Exception {

        private static final long serialVersionUID = 1L;

        public OIDCClientAuthenticationException(String message) {

            super(message);
        }

        public OIDCClientAuthenticationException(String message, Throwable cause) {

            super(message, cause);
        }
    }
}
