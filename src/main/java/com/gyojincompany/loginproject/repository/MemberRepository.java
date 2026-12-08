package com.gyojincompany.loginproject.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import com.gyojincompany.loginproject.entity.Member;
import java.util.Optional;


public interface MemberRepository extends JpaRepository<Member, Long>{
	
	//일반 클래식 회원 아이디로 회원 검색
	Optional<Member> findByLoginId(String loginId);
	
	//구글, 네이버 회원 검색
	Optional<Member> findByProviderAndProviderId(
			String provider,
			String providerId
			);	

}
