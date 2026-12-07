package com.example.docsign.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpMethod
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.security.web.SecurityFilterChain

@ConfigurationProperties("docsign.security")
data class DocSignSecurityProperties(
    val issuer: String,
    val jwkSetUri: String,
    val passwordPepper: String,
    val passwordIterations: Int = 310_000,
)

@Configuration
@EnableConfigurationProperties(DocSignSecurityProperties::class)
class SecurityConfig(private val props: DocSignSecurityProperties) {

    /** Internal callers present tokens from the company identity provider, which signs with PS256. */
    @Bean
    fun jwtDecoder(): JwtDecoder =
        NimbusJwtDecoder.withJwkSetUri(props.jwkSetUri)
            .jwsAlgorithm(SignatureAlgorithm.PS256)
            .build()
            .apply { setJwtValidator(JwtValidators.createDefaultWithIssuer(props.issuer)) }

    /** Local accounts, for external signers who have no login at the identity provider. */
    @Bean
    fun passwordEncoder(): PasswordEncoder =
        Pbkdf2PasswordEncoder(
            props.passwordPepper,
            16,
            props.passwordIterations,
            SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256,
        )

    @Bean
    fun filterChain(http: HttpSecurity): SecurityFilterChain {
        http {
            csrf { ignoringRequestMatchers("/api/**") }
            authorizeHttpRequests {
                authorize("/actuator/health", permitAll)
                authorize("/sign/login", permitAll)
                authorize("/sign/**", hasRole("EXTERNAL_SIGNER"))
                authorize(HttpMethod.POST, "/api/documents/**", hasAuthority("SCOPE_documents:write"))
                authorize("/api/**", authenticated)
                authorize(anyRequest, denyAll)
            }
            formLogin { loginPage = "/sign/login" }
            oauth2ResourceServer { jwt { } }
        }
        return http.build()
    }
}
