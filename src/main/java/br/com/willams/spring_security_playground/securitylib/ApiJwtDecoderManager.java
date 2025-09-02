package br.com.willams.spring_security_playground.securitylib;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Component
@RequiredArgsConstructor
@Slf4j
public class ApiJwtDecoderManager {
    private final Map<String, JwtDecoder> decoders = new ConcurrentHashMap<> ();
    private final ApiSecurityProperties props;

    @Autowired
    public ApiJwtDecoderManager(ApiSecurityProperties props) {
        if (props.getIdps () != null) {
            for (IdpConfig idp : props.getIdps ()) {
                String jwks = idp.getIssuerUri () + "/protocol/openid-connect/certs";
                JwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri (jwks).build ();
                decoders.put (idp.getIssuerUri (), decoder);
            }
        }
    }

    public JwtDecoder getDecoder (String issuerUri) {
        return decoders.get (issuerUri);
    }
}
