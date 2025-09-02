package br.com.willams.spring_security_playground.securitylib;

import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import lombok.extern.slf4j.Slf4j;

@Aspect
@Component
@Slf4j
public class ApiSecurityAspect {
    @Autowired(required = false)
    private ApiSecurityValidator validator;

    @Autowired
    private ApiSecurityProperties properties;

    @Around("@annotation(org.springframework.web.bind.annotation.RequestMapping) || @annotation(org.springframework.web.bind.annotation.GetMapping) || @annotation(org.springframework.web.bind.annotation.PostMapping)")
    public Object secureEndpoint(ProceedingJoinPoint pjp) throws Throwable {
        // Recupera o JWT do contexto de segurança
        Object principal = SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        String sub = null;
        String clientId = null;
        if (principal instanceof Jwt jwt) {
            sub = jwt.getSubject();
            clientId = jwt.getClaimAsString("client_id");
        }

        // Validação via propriedades
        if (properties.isValidateSub() && sub != null) {
            if (validator != null && !validator.validateSub(sub)) {
                log.warn("[SECURITY] sub {} não passou na validação customizada", sub);
                throw new SecurityException("sub não autorizado");
            }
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
        // TODO: multiIdp e outras validações
        return pjp.proceed();
    }
}
