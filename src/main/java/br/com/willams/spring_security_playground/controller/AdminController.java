package br.com.willams.spring_security_playground.controller;

import org.springframework.boot.autoconfigure.security.oauth2.resource.OAuth2ResourceServerProperties.Jwt;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.security.core.annotation.AuthenticationPrincipal;

@RestController
public class AdminController {
    @GetMapping("/api/admin/ping")
    public String ping() {
        return "pong";
    }

    @GetMapping("/users/{userId}")
    @PreAuthorize("#userId == #jwt.sub")
    public String list(@PathVariable String userId, @AuthenticationPrincipal Jwt jwt) {
        return "ok for user " + userId;
    }

}
