package com.gyojincompany.loginproject.security;

import java.io.IOException;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import com.gyojincompany.loginproject.entity.Member;
import com.gyojincompany.loginproject.service.MemberService;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class Oauth2SuccessHandler implements AuthenticationSuccessHandler{
	
	private final MemberService memberService;
	private final JWTUtil jwtUtil;
	
	@Value("${app.frontend-url}")
	private String frontendUrl;

	@Override
	public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
			Authentication authentication) throws IOException, ServletException {
		
		//OAuth2 인증 사용자 정보
		OAuth2AuthenticationToken oauthToken = (OAuth2AuthenticationToken) authentication;
		
		OAuth2User oAuth2User = oauthToken.getPrincipal();
		
		//로그인 제공자 확인
		String provider = oauthToken.getAuthorizedClientRegistrationId();
		
		//구글 또는 네이버 회원 정보
		Map<String, Object> attributes = oAuth2User.getAttributes();
		
		//DB에 회원 정보 저장 또는 기존 회원 조회
		Member member = memberService.saveOAuthMember(provider, attributes);
		
		//JWT 발급
		String jwt = jwtUtil.createToken(member.getLoginId());
		
		//리액트로 이동
		String redirectUrl = frontendUrl + "/oauth2/redirect?token="+jwt;
		
		response.sendRedirect(redirectUrl);
		
	}

}
