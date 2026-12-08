package com.gyojincompany.loginproject.config;

import java.util.List;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import com.gyojincompany.loginproject.security.JWTAuthenticationFilter;
import com.gyojincompany.loginproject.security.Oauth2SuccessHandler;

import lombok.RequiredArgsConstructor;

@Configuration
@RequiredArgsConstructor
public class SecurityConfig {
	
	private final JWTAuthenticationFilter jwtFilter;
	private final Oauth2SuccessHandler oauth2SuccessHandler;
	
	//CORS 설정
	@Bean
    public CorsConfigurationSource corsConfigurationSource() {

        CorsConfiguration config = new CorsConfiguration();

        config.setAllowedOrigins(
            List.of("http://localhost:3000", "http://192.168.0.21:3000")
        );

        config.setAllowedMethods(
            List.of("GET", "POST", "PUT", "DELETE", "OPTIONS")
        );

        config.setAllowedHeaders(
            List.of("Authorization", "Content-Type")
        );

        config.setAllowCredentials(false);

        UrlBasedCorsConfigurationSource source =
            new UrlBasedCorsConfigurationSource();

        source.registerCorsConfiguration("/**", config);

        return source;
    }
	
	//로그인 인증 관리자
	@Bean
	public AuthenticationManager authenticationManager(
			AuthenticationConfiguration configuration ) throws Exception {
		
		return configuration.getAuthenticationManager();
		
	}
	
	//Spring Security 설정
	@Bean
	public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		http
			//CORS 설정
			.cors(cors -> cors.configurationSource(corsConfigurationSource()))			
			//CSRF 비 활성화
			.csrf(csrf -> csrf.disable())
			//세션을 사용하지 않음
			.sessionManagement(session ->
				session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
			)
			//요청 URL별 접근 권한 설정
			.authorizeHttpRequests(auth -> auth
					//일반 회원가입이나 로그인 허가
					.requestMatchers(
						"/api/auth/**"	
					).permitAll()
					//구글이나 네이버 로그인 허용
					.requestMatchers(
						"/auth2/**",
						"/login/oauth2/**"
					).permitAll()
					//그 외는 로그인 인증 필요
					.anyRequest().authenticated()					
			)
			//구글, 네이버 로그인
			.oauth2Login(oauth -> oauth
					.successHandler(oauth2SuccessHandler)
			)
			//JWT 필터 등록
			.addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class);
			
			return http.build();
	}

}
