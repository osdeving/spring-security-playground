package br.com.willams.spring_security_playground.securitylib;

import java.util.HashMap;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Component
@RequiredArgsConstructor
@Slf4j
public class TokenProvider {
    @Autowired
    private CacheManager cacheManager;

    private final ApiSecurityProperties properties;

    public String getToken (String idpName) {
        // Retorna do cache se existir
        Cache cache = cacheManager.getCache ("tokens");
        if (cache != null) {
            String cachedToken = cache.get (idpName, String.class);
            if (cachedToken != null) {
                return cachedToken;
            }
        }
        IdpConfig idp = properties.getIdps ().stream ().filter (i -> i.getName ().equals (idpName)).findFirst ()
                .orElse (null);
        if (idp == null)
            return null;

        // Obtenção via client_credentials
        String tokenEndpoint = idp.getIssuerUri () + "/protocol/openid-connect/token";
        HttpHeaders headers = new HttpHeaders ();
        headers.setContentType (MediaType.APPLICATION_FORM_URLENCODED);
        if (idp.getClientSecret () != null) {
            String basic = idp.getClientId () + ":" + idp.getClientSecret ();
            headers.set (HttpHeaders.AUTHORIZATION,
                    "Basic " + java.util.Base64.getEncoder ().encodeToString (basic.getBytes ()));
        }
        Map<String, String> params = new HashMap<> ();
        params.put ("grant_type", "client_credentials");
        params.put ("scope", "openid");
        HttpEntity<Map<String, String>> entity = new HttpEntity<> (params, headers);
        RestTemplate restTemplate = new RestTemplate ();
        try {
            ResponseEntity<Map> response = restTemplate.postForEntity (tokenEndpoint, entity, Map.class);
            String token = (String) response.getBody ().get ("access_token");
            if (token != null && cache != null) {
                cache.put (idpName, token);
            }
            return token;
        } catch (Exception e) {
            log.error ("Erro ao obter token para IDP {}: {}", idpName, e.getMessage ());
            return null;
        }
    }

    public void cacheToken (String idpName, String token) {
        Cache cache = cacheManager.getCache ("tokens");
        if (cache != null) {
            cache.put (idpName, token);
        }
    }
}
