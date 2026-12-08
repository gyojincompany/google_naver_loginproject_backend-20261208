package com.gyojincompany.loginproject.service;

import java.util.Map;

import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.gyojincompany.loginproject.dto.SignupRequestDto;
import com.gyojincompany.loginproject.entity.Member;
import com.gyojincompany.loginproject.repository.MemberRepository;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class MemberService implements UserDetailsService{
	
	private final MemberRepository memberRepository;
	private final PasswordEncoder passwordEncoder;
	
	//일반 회원가입
	public void signup(SignupRequestDto rDto) {
		
		//아이디 중복 확인
		if(memberRepository.findByLoginId(rDto.getLoginId()).isPresent()) {
			throw new IllegalArgumentException("이미 사용 중인 아이디 입니다.");
		}
		
		Member member = new Member();
		
		member.setLoginId(rDto.getLoginId());
		member.setPassword(passwordEncoder.encode(rDto.getPassword()));
		member.setName(rDto.getName());
		member.setEmail(rDto.getEmail());
		member.setProvider("LOCAL"); //일반 클래식 회원은 LOCAL 로 표기
		memberRepository.save(member);
	}
	
	//일반 클래식 로그인 시 사용자 정보 검색
	@Override
	public UserDetails loadUserByUsername(String loginId) throws UsernameNotFoundException {
		
		Member member = memberRepository.findByLoginId(loginId)
				.orElseThrow(() ->
						new UsernameNotFoundException("회원을 찾을 수 없습니다.")
				);
		
		return User.builder()
				.username(member.getLoginId())
				.password(member.getPassword())
				.roles("USER")
				.build();
	}
	
	//구글 네이버 회원 가입 정보 저장
	public Member saveOAuthMember(
			String provider, //구글인지 네이버인지 확인
			Map<String, Object> attribues) {
		
		String providerId;
		String email;
		String name;
		
		if(provider.equals("google")) {
			providerId = String.valueOf(
					attribues.get("sub"));
			email = (String) attribues.get("email");
			name = (String) attribues.get("name");
					
		} else { //네이버는 response 내에 사용자 정보가 들어 있음
			Map<String, Object> response =
					(Map<String, Object>) attribues.get("response");
			providerId = String.valueOf(
					response.get("id"));
			email = (String) response.get("email");
			name = (String) response.get("name");
		}
		
		return memberRepository
				.findByProviderAndProviderId(provider.toUpperCase(), providerId)
				.orElseGet(()->{
					Member member = new Member();
					
					member.setProvider(provider.toUpperCase());
					member.setProviderId(providerId);
					member.setLoginId(provider + "_" + providerId);
					
					member.setName(name);
					member.setEmail(email);
					return memberRepository.save(member);
				});
		
	}
	

}
