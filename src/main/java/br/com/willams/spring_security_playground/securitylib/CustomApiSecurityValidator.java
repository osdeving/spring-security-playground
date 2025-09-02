package br.com.willams.spring_security_playground.securitylib;

import org.springframework.stereotype.Component;

@Component
public class CustomApiSecurityValidator implements ApiSecurityValidator {
    @Override
    public boolean validateSub (String sub) {
        // Exemplo: só permite sub que começa com "user-"
        return sub != null && sub.startsWith ("user-");
    }

    @Override
    public boolean validateClientId (String clientId) {
        // Exemplo: só permite client_id que não seja "forbidden-client"
        return clientId != null && !clientId.equals ("forbidden-client");
    }
}
