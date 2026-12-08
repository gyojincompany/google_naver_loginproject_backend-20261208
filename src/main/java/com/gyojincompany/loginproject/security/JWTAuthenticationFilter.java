package com.gyojincompany.loginproject.security;

import java.io.IOException;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class JWTAuthenticationFilter extends OncePerRequestFilter {
	
	private final JWTUtil jwtUtil;
	private final CustomUserDetailsService userDetailsService;
	
	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		
		String header = request.getHeader("Authorization");
		//React에서 보내온 Authorization 헤더 저장
		
		if (header != null && header.startsWith("Bearer ")) {
			
			String token = header.substring(7);
			//Bearer 다음에 있는 실제 jwt 토큰 문자열 추출
			
			try {
				
				String username = jwtUtil.getUsername(token);
				//토큰 검증(위조 여부 확인) 후에 username 추출
				//위조 확인 후에 명부에서 직원 정보 찾기
				
				//오늘 출입 허가 명단에 이름을 올리는 작업
				if(SecurityContextHolder.getContext().getAuthentication() == null ) {
					
					UserDetails userDetails = userDetailsService.loadUserByUsername(username);
					
					UsernamePasswordAuthenticationToken authentication =
							new UsernamePasswordAuthenticationToken(									
									userDetails,
									null,
									userDetails.getAuthorities()
							);
					authentication.setDetails(
							new WebAuthenticationDetailsSource()
							.buildDetails(request)							
							);
					
					SecurityContextHolder.getContext()
						.setAuthentication(authentication);
							
				}
				
			} catch(Exception e) { //불량 출입증->출입 허가 없이 초기화
				SecurityContextHolder.clearContext();				
			}
			
		}
		//검사 끝났으니 다음 컨트롤러 요청으로 보내기
		filterChain.doFilter(request, response);
		
	}
	
	

}
