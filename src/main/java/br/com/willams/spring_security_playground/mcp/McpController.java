package br.com.willams.spring_security_playground.mcp;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import br.com.willams.spring_security_playground.security.UserValidationService;

@RestController
@RequestMapping("/mcp")
@RequiredArgsConstructor
@Slf4j
public class McpController {

    private final UserValidationService validationService;

    @PostMapping("/validate-user")
    public ResponseEntity<?> validateUser(@RequestBody McpValidationRequest req,
            @AuthenticationPrincipal Jwt jwt) {
        boolean valid = validationService.isValidUser(req.getUserId(), jwt);
        log.info("MCP validate-user: request.userId={}, jwt.sub={}, valid={}", req.getUserId(), jwt != null ? jwt.getSubject() : null, valid);
        return ResponseEntity.ok(new ValidationResponse(valid));
    }

    public record ValidationResponse(boolean valid) {
    }
}
