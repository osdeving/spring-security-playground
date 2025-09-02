package br.com.willams.spring_security_playground.securitylib;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.context.annotation.Import;

@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Import(ApiSecurityConfig.class)
public @interface EnableApiSecurity {
    boolean validateSub() default false;

    boolean validateClientId() default false;

    String[] allowedClientIds() default {};

    boolean multiIdp() default false;
}
