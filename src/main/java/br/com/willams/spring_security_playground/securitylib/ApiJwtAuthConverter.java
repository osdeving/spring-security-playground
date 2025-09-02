package br.com.willams.spring_security_playground.securitylib;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import lombok.extern.slf4j.Slf4j;

@Slf4j
public class ApiJwtAuthConverter implements Converter<Jwt, Collection<GrantedAuthority>> {
    @Autowired(required = false)
    private ApiSecurityValidator validator;
    @Autowired
    private ApiSecurityProperties properties;

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        List<GrantedAuthority> authorities = new ArrayList<>();
        Object scope = jwt.getClaims().get("scope");
        if (scope instanceof String s) {
            for (String sc : s.split(" ")) {
                authorities.add(new SimpleGrantedAuthority("SCOPE_" + sc));
            }
        }
        Map<String, Object> realmAccess = jwt.getClaim("realm_access");
        if (realmAccess != null) {
            Object roles = realmAccess.get("roles");
            if (roles instanceof Collection<?> rs) {
                authorities.addAll(rs.stream()
                        .filter(Objects::nonNull)
                        .map(Object::toString)
                        .map(r -> new SimpleGrantedAuthority("ROLE_" + r))
                        .collect(Collectors.toList()));
            }
        }
        // Validação plugável
        String sub = jwt.getSubject();
        String clientId = jwt.getClaimAsString("client_id");

        if (properties.isValidateSub() && validator != null && !validator.validateSub(sub)) {
            log.warn("[SECURITY] sub {} não passou na validação customizada", sub);
            throw new SecurityException("sub não autorizado");
        }
        if (properties.isValidateClientId() && clientId != null) {
            if (properties.getAllowedClientIds() != null && !properties.getAllowedClientIds().isEmpty()) {
                if (!properties.getAllowedClientIds().contains(clientId)) {
                    log.warn("[SECURITY] client_id {} não está na lista permitida", clientId);
                    throw new SecurityException("client_id não autorizado");
                }
            }
            if (validator != null && !validator.validateClientId(clientId)) {
                log.warn("[SECURITY] client_id {} não passou na validação customizada", clientId);
                throw new SecurityException("client_id não autorizado");
            }
        }
        return authorities;
    }
}
