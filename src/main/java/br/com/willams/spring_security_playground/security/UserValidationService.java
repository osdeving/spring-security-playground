package br.com.willams.spring_security_playground.security;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;

@Service
public class UserValidationService {
    public boolean isValidUser(String userId, @AuthenticationPrincipal Jwt jwt) {
        if (jwt == null) return false;
        String sub = jwt.getSubject();
        return sub != null && sub.equals(userId);
    }
}
