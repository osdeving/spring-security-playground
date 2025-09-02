package br.com.willams.spring_security_playground.securitylib;

public interface ApiSecurityValidator {
    /**
     * Valida o sub do usuário autenticado.
     * 
     * @param sub valor do claim sub
     * @return true se passou, false se bloqueia
     */
    default boolean validateSub(String sub) {
        return true;
    }

    /**
     * Valida o client_id do token
     * 
     * @param clientId valor do claim client_id
     * @return true se passou, false se bloqueia
     */
    default boolean validateClientId(String clientId) {
        return true;
    }
}
