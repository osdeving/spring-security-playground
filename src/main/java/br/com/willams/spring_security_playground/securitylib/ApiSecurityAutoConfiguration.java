package br.com.willams.spring_security_playground.securitylib;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@ConditionalOnClass(HttpSecurity.class)
@ConditionalOnProperty(prefix = "securitylib", name = "enabled", havingValue = "true", matchIfMissing = true)
public class ApiSecurityAutoConfiguration {
    @Autowired
    private ApiSecurityProperties properties;

    @Bean
    public SecurityFilterChain apiSecurityFilterChain (HttpSecurity http) throws Exception {
        JwtAuthenticationConverter jwtConv = new JwtAuthenticationConverter ();
        jwtConv.setJwtGrantedAuthoritiesConverter (new ApiJwtAuthConverter ());

        http.csrf (csrf -> csrf.disable ()).authorizeHttpRequests (auth -> auth.anyRequest ().authenticated ())
                .oauth2ResourceServer (oauth -> oauth.jwt (jwt -> jwt.jwtAuthenticationConverter (jwtConv)));
        return http.build ();
    }
}
