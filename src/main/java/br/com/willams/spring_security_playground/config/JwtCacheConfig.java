package br.com.willams.spring_security_playground.config;

import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.cache.caffeine.CaffeineCacheManager;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

@Configuration
@EnableCaching
class JwtCacheConfig {
    @Bean CacheManager cacheManager() { return new CaffeineCacheManager("jwks"); }

    @Bean JwtDecoder jwtDecoder(CacheManager cm, @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer) {
        String jwks = issuer + "/protocol/openid-connect/certs";
        return NimbusJwtDecoder.withJwkSetUri(jwks).cache(cm.getCache("jwks")).build();
    }
}
