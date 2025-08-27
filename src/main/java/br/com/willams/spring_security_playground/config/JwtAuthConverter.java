package br.com.willams.spring_security_playground.config;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import lombok.extern.slf4j.Slf4j;

// ANSI escape codes para cor amarela
final class Ansi {
  static final String YELLOW = "\u001B[33m";
  static final String RESET = "\u001B[0m";
}

@Slf4j
public class JwtAuthConverter implements Converter<Jwt, Collection<GrantedAuthority>> {
  @Override
  public Collection<GrantedAuthority> convert(Jwt jwt) {
    log.info(Ansi.YELLOW + "Decodificando token JWT..." + Ansi.RESET);
    log.info(Ansi.YELLOW + "sub = {}" + Ansi.RESET, jwt.getSubject());
    log.info(Ansi.YELLOW + "claims = {}" + Ansi.RESET, jwt.getClaims());
    List<GrantedAuthority> authorities = new ArrayList<>();
    // scopes → SCOPE_*
    Object scope = jwt.getClaims().get("scope");
    if (scope != null) {
      log.info(Ansi.YELLOW + "scope = {}" + Ansi.RESET, scope);
    }
    if (scope instanceof String s) {
      for (String sc : s.split(" ")) {
        authorities.add(new SimpleGrantedAuthority("SCOPE_" + sc));
      }
    }
    // realm roles → ROLE_*
    Map<String, Object> realmAccess = jwt.getClaim("realm_access");
    if (realmAccess != null) {
      log.info(Ansi.YELLOW + "realm_access = {}" + Ansi.RESET, realmAccess);
    }
    if (realmAccess != null) {
      Object roles = realmAccess.get("roles");
      if (roles != null) {
        log.info(Ansi.YELLOW + "realm roles = {}" + Ansi.RESET, roles);
      }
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
