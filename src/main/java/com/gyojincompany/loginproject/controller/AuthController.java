package com.gyojincompany.loginproject.controller;

import java.util.Map;

import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.gyojincompany.loginproject.dto.LoginRequestDto;
import com.gyojincompany.loginproject.dto.SignupRequestDto;
import com.gyojincompany.loginproject.entity.Member;
import com.gyojincompany.loginproject.repository.MemberRepository;
import com.gyojincompany.loginproject.security.JWTUtil;
import com.gyojincompany.loginproject.service.MemberService;

import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {
	
	private final MemberService memberService;
	private final MemberRepository memberRepository;
	private final AuthenticationManager authenticationManager;
	private final JWTUtil jwtUtil;
	
	//회원가입
	@PostMapping("/signup")
	public ResponseEntity<?> signup(@RequestBody SignupRequestDto rDto) {
		try {
			memberService.signup(rDto);
			return ResponseEntity.ok(Map.of("message","회원가입 성공!"));
		} catch(IllegalArgumentException e) {
			return ResponseEntity.badRequest().body(
				Map.of("message", e.getMessage())	
				);
		}
	}
	
	//일반 회원 로그인
	@PostMapping("/login")
	public ResponseEntity<?> login(@RequestBody LoginRequestDto loginDto) {
		try {
			
			Authentication authentication = 
					authenticationManager.authenticate(
						new UsernamePasswordAuthenticationToken(
								loginDto.getLoginId(), 
								loginDto.getPassword()
							)	
						);
			//로그인 아이디 가져오기
			String loginId = authentication.getName();
			
			//JWT 생성
			String token = jwtUtil.createToken(loginId);
			
			return ResponseEntity.ok(Map.of("token",token));
			
		} catch(AuthenticationException e) {
			
			return ResponseEntity.status(401).body(
				Map.of("message","아이디 또는 비밀번호 오휴")
				);
		}
	}
	
	//현재 로그인한 사용자 정보 me
	@GetMapping("/me")
	public ResponseEntity<?> me(Authentication authentication) {
		Member member = memberRepository.findByLoginId(authentication.getName())
				.orElseThrow();
		return ResponseEntity.ok(
			Map.of(
				"loginId", member.getLoginId(),
				"name", member.getName(),
				"email", member.getEmail(),
				"provider", member.getProvider()
			)	
		);
	}
	
}
