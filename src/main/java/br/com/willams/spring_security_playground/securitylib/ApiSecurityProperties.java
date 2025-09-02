package br.com.willams.spring_security_playground.securitylib;

import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "securitylib")
public class ApiSecurityProperties {
    private List<IdpConfig> idps;
    private boolean validateSub = false;
    private boolean validateClientId = false;
    private List<String> allowedClientIds;
    private boolean multiIdp = false;
    private String defaultIdp;

    public List<IdpConfig> getIdps() {
        return idps;
    }

    public void setIdps(List<IdpConfig> idps) {
        this.idps = idps;
    }

    public String getDefaultIdp() {
        return defaultIdp;
    }

    public void setDefaultIdp(String defaultIdp) {
        this.defaultIdp = defaultIdp;
    }

    public boolean isValidateSub() {
        return validateSub;
    }

    public void setValidateSub(boolean validateSub) {
        this.validateSub = validateSub;
    }

    public boolean isValidateClientId() {
        return validateClientId;
    }

    public void setValidateClientId(boolean validateClientId) {
        this.validateClientId = validateClientId;
    }

    public List<String> getAllowedClientIds() {
        return allowedClientIds;
    }

    public void setAllowedClientIds(List<String> allowedClientIds) {
        this.allowedClientIds = allowedClientIds;
    }

    public boolean isMultiIdp() {
        return multiIdp;
    }

    public void setMultiIdp(boolean multiIdp) {
        this.multiIdp = multiIdp;
    }
}
