package br.com.willams.spring_security_playground.securitylib;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

@Component
public class ApiJwtDecoderResolver {
    @Autowired
    private ApiJwtDecoderManager decoderManager;

    public Authentication resolveAndAuthenticate(String token) {
        // Decodifica o token para obter o issuer
        String issuer = JwtUtils.extractIssuer(token); // Utilitário para extrair o issuer do JWT
        JwtDecoder decoder = decoderManager.getDecoder(issuer);
        if (decoder == null)
            throw new IllegalArgumentException("Issuer não suportado: " + issuer);
        JwtAuthenticationProvider provider = new JwtAuthenticationProvider(decoder);
        Authentication auth = provider.authenticate(new JwtAuthenticationToken(decoder.decode(token)));
        SecurityContextHolder.getContext().setAuthentication(auth);
        return auth;
    }
}
