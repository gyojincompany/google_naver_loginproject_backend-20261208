package com.gyojincompany.loginproject.security;

import java.nio.charset.StandardCharsets;
import java.util.Date;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

//jwt 토큰을 생성해주는 클래스
@Component
public class JWTUtil {
	
	private final SecretKey key;
	private final long expiration;
	
	public JWTUtil(			
			@Value("${jwt.secret}") String secret,
			@Value("${jwt.expiration}") long expiration) {
	
		this.key = Keys.hmacShaKeyFor(
			secret.getBytes(StandardCharsets.UTF_8)	
		);				
		this.expiration = expiration;
	}
	
	// JWT 토큰 생성 발급
	public String createToken(String username, String role) {
		
		//토큰의 유효기간(30분)
		Date now = new Date(); //현재시간
		Date expiredDate = new Date(now.getTime() + expiration); //현재시간 + 30분
		
		return Jwts.builder()
				.subject(username) //tiger
				.claim("role", role) //USER
				.issuedAt(now) //발급 시간
				.expiration(expiredDate) //만료 시간
				.signWith(key) //서버에서 서명
				.compact();
	}
	
	//JWT 토큰 검증 및 정보 추출
	public Claims getClaims(String token) {
		
		return Jwts.parser()
				.verifyWith(key)
				.build()
				.parseSignedClaims(token)
				.getPayload();
		
	}
	
	//토큰 검증 후에 토큰에서 user와 role 추출
	public String getUsername(String token) {
		return getClaims(token).getSubject();
	}
	
	public String getRole(String token) {
		return getClaims(token).get("role",String.class);
	}
}
