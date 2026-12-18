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

import org.apache.commons.lang.StringUtils;
import org.wso2.carbon.identity.application.authenticator.oidc.OIDCAuthenticatorConstants;
import org.wso2.carbon.identity.application.authenticator.oidc.util.OIDCClientAuthenticationUtil;
import org.wso2.carbon.identity.application.common.model.FederatedAuthenticatorConfig;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.application.common.model.Property;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.idp.mgt.IdentityProviderManagementClientException;
import org.wso2.carbon.idp.mgt.IdentityProviderManagementException;
import org.wso2.carbon.idp.mgt.listener.AbstractIdentityProviderMgtListener;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.wso2.carbon.identity.application.authenticator.oidc.util.OIDCErrorConstants.ErrorMessages
        .INVALID_CLIENT_AUTHENTICATION_CONFIG;

/**
 * Rejects an OIDC connection whose client authentication settings can't work, when it is created or updated, instead
 * of failing at login. Connections that don't set ClientAuthenticationMethod aren't checked. A private_key_jwt
 * connection is also rejected when its client ID is an issuer of this server, because the tenant key signs its client
 * assertions.
 * <p>
 * When a saved connection carries both ClientAuthenticationMethod and the deprecated IsBasicAuthEnabled flag, the flag
 * is set to match the method, so stored settings never contradict each other. The flag is left alone when it isn't
 * sent, so clients that only send one of the two see no change.
 */
public class OIDCClientAuthenticationValidationListener extends AbstractIdentityProviderMgtListener {

    @Override
    public int getDefaultOrderId() {

        return 60;
    }

    @Override
    public boolean doPreAddIdP(IdentityProvider identityProvider, String tenantDomain)
            throws IdentityProviderManagementException {

        validateAndAlign(identityProvider, tenantDomain);
        return true;
    }

    @Override
    public boolean doPreUpdateIdP(String oldIdPName, IdentityProvider identityProvider, String tenantDomain)
            throws IdentityProviderManagementException {

        validateAndAlign(identityProvider, tenantDomain);
        return true;
    }

    @Override
    public boolean doPreUpdateIdPByResourceId(String resourceId, IdentityProvider identityProvider,
                                              String tenantDomain) throws IdentityProviderManagementException {

        validateAndAlign(identityProvider, tenantDomain);
        return true;
    }

    private void validateAndAlign(IdentityProvider identityProvider, String tenantDomain)
            throws IdentityProviderManagementException {

        if (identityProvider == null || identityProvider.getFederatedAuthenticatorConfigs() == null) {
            return;
        }
        for (FederatedAuthenticatorConfig config : identityProvider.getFederatedAuthenticatorConfigs()) {
            if (config == null || !OIDCAuthenticatorConstants.AUTHENTICATOR_NAME.equals(config.getName())
                    || config.getProperties() == null) {
                continue;
            }
            Map<String, String> properties = new HashMap<>();
            for (Property property : config.getProperties()) {
                if (property != null && property.getName() != null) {
                    properties.put(property.getName(), property.getValue());
                }
            }
            String error = OIDCClientAuthenticationUtil.validateClientAuthentication(properties);
            if (error == null && OIDCClientAuthenticationUtil.PRIVATE_KEY_JWT.equals(
                    OIDCClientAuthenticationUtil.getClientAuthenticationMethod(properties))) {
                error = OIDCClientAuthenticationUtil.validateClientAssertionIssuer(
                        properties.get(OIDCAuthenticatorConstants.CLIENT_ID), getServerIssuers(tenantDomain));
            }
            if (error != null) {
                throw new IdentityProviderManagementClientException(INVALID_CLIENT_AUTHENTICATION_CONFIG.getCode(),
                        String.format(INVALID_CLIENT_AUTHENTICATION_CONFIG.getMessage(),
                                identityProvider.getIdentityProviderName(), error));
            }
            alignBasicAuthFlag(config.getProperties(),
                    properties.get(OIDCAuthenticatorConstants.CLIENT_AUTHENTICATION_METHOD));
        }
    }

    private static Set<String> getServerIssuers(String tenantDomain) throws IdentityProviderManagementException {

        try {
            return OIDCClientAuthenticationUtil.getServerIssuers(tenantDomain);
        } catch (IdentityOAuth2Exception e) {
            throw new IdentityProviderManagementException("Error while resolving the issuers of tenant: "
                    + tenantDomain, e);
        }
    }

    /**
     * Sets IsBasicAuthEnabled to true for client_secret_basic and to false for any other method, when both are sent.
     */
    private void alignBasicAuthFlag(Property[] properties, String clientAuthenticationMethod) {

        if (StringUtils.isBlank(clientAuthenticationMethod)) {
            return;
        }
        for (Property property : properties) {
            if (property != null && OIDCAuthenticatorConstants.IS_BASIC_AUTH_ENABLED.equals(property.getName())) {
                property.setValue(String.valueOf(OIDCClientAuthenticationUtil.CLIENT_SECRET_BASIC
                        .equals(clientAuthenticationMethod.trim())));
            }
        }
    }
}
