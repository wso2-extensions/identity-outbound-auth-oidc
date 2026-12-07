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
import com.nimbusds.jose.JOSEObjectType;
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
import org.wso2.carbon.identity.application.authentication.framework.config.builder.FileBasedConfigurationBuilder;
import org.wso2.carbon.identity.application.authentication.framework.config.model.AuthenticatorConfig;
import org.wso2.carbon.identity.application.authenticator.oidc.CustomURLConnectionClient;
import org.wso2.carbon.identity.application.authenticator.oidc.OIDCAuthenticatorConstants;
import org.wso2.carbon.identity.application.common.model.FederatedAuthenticatorConfig;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.application.common.model.Property;
import org.wso2.carbon.identity.application.common.util.IdentityApplicationConstants;
import org.wso2.carbon.identity.application.common.util.IdentityApplicationManagementUtil;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.idp.mgt.IdentityProviderManagementException;
import org.wso2.carbon.idp.mgt.IdentityProviderManager;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLSocketFactory;

/**
 * Applies the client authentication method of a federated OIDC connection to its token request.
 * Supports client_secret_basic, client_secret_post, private_key_jwt (OIDC Core 1.0 section 9, RFC 7523) and mutual
 * TLS (tls_client_auth, RFC 8705 section 2). The client sends the same request whether the provider checks its
 * certificate against a CA (tls_client_auth) or against a registered copy (self_signed_tls_client_auth), so
 * tls_client_auth covers both.
 */
public class OIDCClientAuthenticationUtil {

    public static final String CLIENT_SECRET_BASIC = "client_secret_basic";
    public static final String CLIENT_SECRET_POST = "client_secret_post";
    public static final String PRIVATE_KEY_JWT = "private_key_jwt";
    public static final String TLS_CLIENT_AUTH = "tls_client_auth";
    public static final Set<String> SUPPORTED_CLIENT_AUTHENTICATION_METHODS = Collections.unmodifiableSet(
            new LinkedHashSet<>(Arrays.asList(CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, PRIVATE_KEY_JWT,
                    TLS_CLIENT_AUTH)));

    public static final String CLIENT_ASSERTION_TYPE = "client_assertion_type";
    public static final String CLIENT_ASSERTION = "client_assertion";
    public static final String CLIENT_ASSERTION_TYPE_JWT_BEARER =
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    public static final long CLIENT_ASSERTION_VALIDITY_MILLIS = 300_000L;
    public static final String CLIENT_ASSERTION_JWT_TYPE = "client-authentication+jwt";
    /**
     * OIDC authenticator parameter (deployment.toml: [authentication.authenticator.oidc.parameters]). Set it to false
     * to leave the typ header out of client assertions, for a provider that rejects it.
     */
    public static final String CLIENT_ASSERTION_EXPLICIT_TYPING = "ClientAssertionExplicitTyping";

    private static final String RESIDENT_IDP_ENTITY_ID = "IdPEntityId";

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
     * Creates the HTTP client for the token request. For tls_client_auth it presents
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
        if (!TLS_CLIENT_AUTH.equals(method)) {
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
     * Creates the TLS socket factory for the user info request. For tls_client_auth it presents the tenant key and
     * certificate, as the token request does, because a provider that binds access tokens to the client certificate
     * (RFC 8705 section 3) accepts the token only over TLS with that certificate. Null for every other method, which
     * keeps the JVM defaults.
     *
     * @param authenticatorProperties Connection properties.
     * @param tenantDomain            Tenant whose key is the TLS client key.
     * @return TLS socket factory, or null.
     * @throws OAuthSystemException If the tenant key and certificate cannot be loaded.
     */
    public static SSLSocketFactory createUserInfoSocketFactory(Map<String, String> authenticatorProperties,
                                                               String tenantDomain) throws OAuthSystemException {

        if (!TLS_CLIENT_AUTH.equals(getClientAuthenticationMethod(authenticatorProperties))) {
            return null;
        }
        return createHttpClient(authenticatorProperties, tenantDomain).createSSLSocketFactory();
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
            // Connections saved before the save-time check existed are checked here too.
            String error = validateClientAssertionIssuer(clientId, getServerIssuers(tenantDomain));
            if (error != null) {
                throw new OAuthSystemException(error);
            }
            return buildClientAssertion(clientId, tokenEndpoint, privateKey, kid, isExplicitTypingEnabled());
        } catch (IdentityOAuth2Exception e) {
            throw new OAuthSystemException("Error while building the client assertion for tenant: " + tenantDomain,
                    e);
        }
    }

    /**
     * Checks that a private_key_jwt client ID isn't an issuer of this server. The client ID becomes the iss and sub
     * of an assertion signed with the tenant key, the key that also signs the tenant's ID tokens, so such a client ID
     * would let the assertion pass as a token this server issued.
     *
     * @param clientId      Client ID at the external provider.
     * @param serverIssuers Issuers this server uses for the tenant (see getServerIssuers).
     * @return Why the client ID can't be used, or null if it can.
     */
    public static String validateClientAssertionIssuer(String clientId, Collection<String> serverIssuers) {

        String normalizedClientId = normalizeIssuer(clientId);
        if (normalizedClientId.isEmpty() || serverIssuers == null) {
            return null;
        }
        for (String issuer : serverIssuers) {
            if (normalizedClientId.equals(normalizeIssuer(issuer))) {
                return "Client ID can't be an issuer of this server (" + issuer.trim() + ") for "
                        + PRIVATE_KEY_JWT + ".";
            }
        }
        return null;
    }

    /**
     * Returns the issuers this server uses for a tenant: the ID token issuer and the resident identity provider's
     * entity ID.
     *
     * @param tenantDomain Tenant domain.
     * @return Issuers, without blanks.
     * @throws IdentityOAuth2Exception If an issuer can't be resolved.
     */
    public static Set<String> getServerIssuers(String tenantDomain) throws IdentityOAuth2Exception {

        Set<String> issuers = new LinkedHashSet<>();
        addIfNotBlank(issuers, OAuth2Util.getIdTokenIssuer(tenantDomain));
        try {
            IdentityProvider residentIdP = IdentityProviderManager.getInstance().getResidentIdP(tenantDomain);
            if (residentIdP != null) {
                FederatedAuthenticatorConfig oidcConfig = IdentityApplicationManagementUtil.getFederatedAuthenticator(
                        residentIdP.getFederatedAuthenticatorConfigs(),
                        IdentityApplicationConstants.Authenticator.OIDC.NAME);
                if (oidcConfig != null) {
                    Property entityId = IdentityApplicationManagementUtil.getProperty(oidcConfig.getProperties(),
                            RESIDENT_IDP_ENTITY_ID);
                    if (entityId != null) {
                        addIfNotBlank(issuers, entityId.getValue());
                    }
                }
            }
        } catch (IdentityProviderManagementException e) {
            throw new IdentityOAuth2Exception("Error while loading the resident identity provider of tenant: "
                    + tenantDomain, e);
        }
        return issuers;
    }

    /**
     * Builds a private_key_jwt client assertion: iss and sub are the client ID and aud is the token endpoint
     * (OIDC Core 1.0 section 9), signed with RS256. The kid matches the key published at the tenant /oauth2/jwks.
     * With explicit typing, the typ header is client-authentication+jwt (draft-ietf-oauth-rfc7523bis), so the
     * assertion can't be mistaken for another JWT signed with the same key, such as an ID token.
     *
     * @param clientId       Client ID at the external provider.
     * @param tokenEndpoint  Token endpoint of the external provider. Must be https.
     * @param privateKey     Signing key.
     * @param kid            Key ID of the signing key.
     * @param explicitTyping Whether to set the typ header.
     * @return Serialized, signed client assertion.
     * @throws OAuthSystemException If the input is invalid or signing fails.
     */
    public static String buildClientAssertion(String clientId, String tokenEndpoint, PrivateKey privateKey,
                                              String kid, boolean explicitTyping) throws OAuthSystemException {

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
            JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid);
            if (explicitTyping) {
                header.type(new JOSEObjectType(CLIENT_ASSERTION_JWT_TYPE));
            }
            SignedJWT jwt = new SignedJWT(header.build(), claims);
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

    /**
     * Explicit typing is on unless the OIDC authenticator parameter ClientAssertionExplicitTyping is false.
     */
    private static boolean isExplicitTypingEnabled() {

        AuthenticatorConfig config = FileBasedConfigurationBuilder.getInstance()
                .getAuthenticatorBean(OIDCAuthenticatorConstants.AUTHENTICATOR_NAME);
        String value = config == null || config.getParameterMap() == null ? null
                : config.getParameterMap().get(CLIENT_ASSERTION_EXPLICIT_TYPING);
        return StringUtils.isBlank(value) || Boolean.parseBoolean(value.trim());
    }

    private static String normalizeIssuer(String issuer) {

        return StringUtils.stripEnd(StringUtils.trimToEmpty(issuer), "/").toLowerCase(Locale.ENGLISH);
    }

    private static void addIfNotBlank(Set<String> values, String value) {

        if (StringUtils.isNotBlank(value)) {
            values.add(value);
        }
    }
}
