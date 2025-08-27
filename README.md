# Spring Security — Resource Server + OAuth2 Client (Keycloak)

> **Objetivo:** Criar um app **Spring Boot 3.x** com **Spring Security 6.x** que:
>
> 1. **Valida JWT** emitido pelo Keycloak (Resource Server),
> 2. **Obtém token via client\_credentials** para chamar APIs externas (OAuth2 Client),
>    usando o realm `dev` e o client `api-caller` que configuramos.

---

## 0) Versões

* Java 17+
* Spring Boot 3.3.x (ou 3.2+)
* Spring Security 6.x

---

## 1) Dependências (Maven)

`pom.xml` (trecho):

```xml
<dependencies>
  <dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-web</artifactId>
  </dependency>

  <!-- Resource Server (JWT) -->
  <dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-oauth2-resource-server</artifactId>
  </dependency>

  <!-- OAuth2 Client (client_credentials + WebClient) -->
  <dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-oauth2-client</artifactId>
  </dependency>

  <!-- (Opcional) Cache p/ JWKS (NimbusJwtDecoder.cache) -->
  <dependency>
    <groupId>com.github.ben-manes.caffeine</groupId>
    <artifactId>caffeine</artifactId>
  </dependency>
</dependencies>
```

**Comando (opcional) para gerar projeto com Spring Initializr):**

```bash
mvn -v
# deve ver Java 17+
```

**Você deverá ver algo como:** `Apache Maven 3.x.x` e `Java version: 17`.

---

## 2) Configuração — `application.yml`

```yaml
server:
  port: 8081

spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: http://localhost:18080/realms/dev
      client:
        provider:
          kc:
            token-uri: http://localhost:18080/realms/dev/protocol/openid-connect/token
        registration:
          minha-api-ext:
            provider: kc
            authorization-grant-type: client_credentials
            client-id: api-caller
            client-secret: ${KC_CLIENT_SECRET:changeme}
            scope: admin

# (Opcional) Exemplo de cache simples p/ JWKS — habilitado via bean abaixo
spring:
  cache:
    type: caffeine
```

---

## 3) Segurança — Resource Server (JWT)

`SecurityConfig.java`:

```java
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
  @Bean
  SecurityFilterChain api(HttpSecurity http) throws Exception {
    return http
        .csrf(csrf -> csrf.disable())
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/actuator/health", "/public/**").permitAll()
            .requestMatchers("/api/admin/**").hasAuthority("SCOPE_admin")
            .anyRequest().authenticated()
        )
        .oauth2ResourceServer(oauth -> oauth.jwt())
        .build();
  }
}
```

### (Opcional) Usar **roles do Keycloak** (`realm_access.roles`)

Se quiser autorizar por roles (ex.: `ROLE_admin`) além de scopes, adicione um conversor:

`KeycloakJwtAuthConverter.java`:

```java
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.*;
import java.util.stream.Collectors;

public class KeycloakJwtAuthConverter implements Converter<Jwt, Collection<GrantedAuthority>> {
  @Override public Collection<GrantedAuthority> convert(Jwt jwt) {
    List<GrantedAuthority> authorities = new ArrayList<>();
    // scopes → SCOPE_*
    Object scope = jwt.getClaims().get("scope");
    if (scope instanceof String s) {
      for (String sc : s.split(" ")) {
        authorities.add(new SimpleGrantedAuthority("SCOPE_" + sc));
      }
    }
    // realm roles → ROLE_*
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
    return authorities;
  }
}
```

`SecurityConfig.java` (registrando o conversor):

```java
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

@Bean
SecurityFilterChain api(HttpSecurity http) throws Exception {
  JwtAuthenticationConverter jwtConv = new JwtAuthenticationConverter();
  jwtConv.setJwtGrantedAuthoritiesConverter(new KeycloakJwtAuthConverter());

  return http
      .csrf(csrf -> csrf.disable())
      .authorizeHttpRequests(auth -> auth
          .requestMatchers("/actuator/health", "/public/**").permitAll()
          .requestMatchers("/api/admin/**").hasAuthority("SCOPE_admin")
          // ou: .hasRole("admin") se usar ROLE_admin
          .anyRequest().authenticated()
      )
      .oauth2ResourceServer(oauth -> oauth.jwt(jwt -> jwt.jwtAuthenticationConverter(jwtConv)))
      .build();
}
```

### (Opcional) Cache de JWKS para validar tokens

```java
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.cache.caffeine.CaffeineCacheManager;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

@Configuration
@EnableCaching
class JwtCacheConfig {
  @Bean CacheManager cacheManager() { return new CaffeineCacheManager("jwks"); }

  @Bean JwtDecoder jwtDecoder(CacheManager cm,
      @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuer) {
    // Descoberta automática pega jwk-set-uri; construímos manual para plugar cache
    String jwks = issuer + "/protocol/openid-connect/certs";
    return NimbusJwtDecoder.withJwkSetUri(jwks).cache(cm.getCache("jwks")).build();
  }
}
```

---

## 4) Controller de teste (protegido por `SCOPE_admin`)

`AdminController.java`:

```java
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AdminController {
  @GetMapping("/api/admin/ping")
  public String ping() { return "pong"; }
}
```

**Comando (rodar app):**

```bash
mvn spring-boot:run
```

**Você deverá ver algo como:** `Started … Tomcat started on port(s): 8081`.

**Teste (sem token):**

```bash
curl -i http://localhost:8081/api/admin/ping
```

**Você deverá ver algo como:** `HTTP/1.1 401 Unauthorized`.

**Teste (com token do Keycloak):**

```bash
curl -s -H "Authorization: Bearer $ACCESS_TOKEN" http://localhost:8081/api/admin/ping
```

**Você deverá ver algo como:**

```
pong
```

---

## 5) OAuth2 Client — obter token **client\_credentials** automaticamente no WebClient

`OAuth2ClientConfig.java`:

```java
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.*;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.reactive.function.client.ServletOAuth2AuthorizedClientExchangeFilterFunction;
import org.springframework.web.reactive.function.client.WebClient;

@Configuration
public class OAuth2ClientConfig {
  @Bean
  OAuth2AuthorizedClientManager authorizedClientManager(
      ClientRegistrationRepository registrations) {
    var provider = OAuth2AuthorizedClientProviderBuilder.builder()
        .clientCredentials()
        .build();

    var service = new InMemoryOAuth2AuthorizedClientService(registrations);
    var manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, service);
    manager.setAuthorizedClientProvider(provider);
    return manager;
  }

  @Bean
  WebClient webClient(OAuth2AuthorizedClientManager manager) {
    var oauth2 = new ServletOAuth2AuthorizedClientExchangeFilterFunction(manager);
    oauth2.setDefaultClientRegistrationId("minha-api-ext");
    return WebClient.builder().apply(oauth2.oauth2Configuration()).build();
  }
}
```

`ExternalCaller.java` (exemplo de chamada):

```java
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

@Service
public class ExternalCaller {
  private final WebClient wc;
  public ExternalCaller(WebClient wc) { this.wc = wc; }

  public Mono<String> callProtectedApi() {
    // Troque pela URL real da sua API protegida
    return wc.get().uri("http://localhost:8081/api/admin/ping").retrieve().bodyToMono(String.class);
  }
}
```

`ExternalController.java`:

```java
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ExternalController {
  private final ExternalCaller caller;
  public ExternalController(ExternalCaller caller) { this.caller = caller; }

  @GetMapping("/test/call-external")
  public String call() { return caller.callProtectedApi().block(); }
}
```

**Como funciona:**

* O `WebClient` injeta um **Bearer** automático obtido por `client_credentials` usando o registro `minha-api-ext` (Keycloak / client `api-caller`).
* O token é **cacheado** internamente até expirar; depois é renovado automaticamente pelo `AuthorizedClientManager`.

**Teste:**

```bash
curl -s http://localhost:8081/test/call-external
```

**Você deverá ver algo como:** `pong`

> Se a API alvo for outro serviço, ajuste a URL em `ExternalCaller`. Se esse alvo também exigir `SCOPE_admin`, garanta que o registro tenha `scope: admin` no `application.yml`.

---

## 6) Dicas de produção

* Use `issuer-uri` sempre que possível (descoberta OIDC).
* Valide **audience** se sua API exigir (adicionar `JwtValidator`).
* Coloque Keycloak atrás de TLS e configure `KC_PROXY=edge`/`KC_HOSTNAME`.
* Persistência de `OAuth2AuthorizedClientService` (JDBC) se quiser compartilhar cache de tokens entre instâncias.
* Monitore expiração de JWKS / rotação de chaves.

---

## 7) Checklist de testes rápidos

1. **Token sem scope** → `/api/admin/**` deve 401.
2. **Token com `scope=admin`** → `/api/admin/ping` retorna `pong`.
3. **WebClient com client\_credentials** → `/test/call-external` retorna `pong`.

Pronto! Você tem um Resource Server validando JWT do Keycloak e um OAuth2 Client que pega token automaticamente para chamar endpoints protegidos.


## 8) Apêndices


### Obter token

curl -s -u "api-caller:nruLLIbaSK5BXgOO7JBrSrqP25iE6DbN" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&scope=admin" \
  http://192.168.15.2:18080/realms/dev/protocol/openid-connect/token

 ### Pegar o access_token e colocar em variável

  ACCESS_TOKEN=$(curl -s -u "api-caller:nruLLIbaSK5BXgOO7JBrSrqP25iE6DbN" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&scope=admin" \
  http://192.168.15.2:18080/realms/dev/protocol/openid-connect/token \
  | jq -r .access_token) && echo "token ok (${#ACCESS_TOKEN} chars)"

  ### Chamar a API

  curl -i -H "Authorization: Bearer $ACCESS_TOKEN" \
  http://localhost:8089/api/admin/ping
