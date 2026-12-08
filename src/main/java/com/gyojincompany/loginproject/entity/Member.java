package com.gyojincompany.loginproject.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import lombok.Getter;
import lombok.Setter;

@Entity
@Getter
@Setter
public class Member {
	
	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;
	
	//일반 클래식 로그인 아이디 
	//소셜 회원은 자동으로 생성
	@Column(unique = true)
	private String loginId;
	
	//일반 클래식 가입 회원->비밀번호가 암호화 되서 저장
	//소셜 회원은 비밀번호 없음
	private String password;
	
	private String name;
	
	private String email;
	
	// local, google, naver
	private String provider;
	
	//구글 또는 네이버에서 전달한 고유 사용자 ID
	private String providerId;
}
