package br.com.willams.spring_security_playground.securitylib;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Configuration;

@Configuration
public class ApiSecurityConfig {
    @Autowired
    private ApiSecurityProperties properties;
    // Aqui será configurada a lógica de segurança, AOP, etc.
    // Exemplo: acessar propriedades
    // properties.isValidateSub(), properties.getAllowedClientIds(), etc.
}
