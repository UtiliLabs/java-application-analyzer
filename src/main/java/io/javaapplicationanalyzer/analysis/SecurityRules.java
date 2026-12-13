package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.Confidence;

import io.javaapplicationanalyzer.model.StableId;
import io.javaapplicationanalyzer.model.FindingFact;
import io.javaapplicationanalyzer.model.FindingScope;
import io.javaapplicationanalyzer.model.RuleEvaluationFact;
import io.javaapplicationanalyzer.model.RuleObservationFact;
import io.javaapplicationanalyzer.model.RuleSiteFact;
import io.javaapplicationanalyzer.model.RuleScopeProof;

import java.util.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.Settings;

/** 오프라인 규칙 카탈로그. 위험 패턴과 실제 악용 가능성을 분리한다. */
public final class SecurityRules {
    private enum EvidenceType { DECLARATION, CONFIGURATION, DECLARATION_OR_CONFIGURATION, FLOW, CORRELATION, USER_DECLARATION }

    /** 규칙의 설명과 조치 지식을 동일 식별자로 관리한다. */
    public static final class Rule {
        final String id,severity,cwe,reason,impact,fix,alternative,example,check;
        final EvidenceType evidenceType;
        final String technology;
        Rule(String id,String severity,String cwe,String reason,String impact,String fix,String alternative,String example,String check){
            this(id,severity,cwe,EvidenceType.USER_DECLARATION,"User-defined matcher",reason,impact,fix,alternative,example,check);
        }
        Rule(String id,String severity,String cwe,EvidenceType evidenceType,String technology,String reason,String impact,
             String fix,String alternative,String example,String check){
            this.id=id;this.severity=severity;this.cwe=cwe;this.evidenceType=evidenceType;this.technology=technology;
            this.reason=reason;this.impact=impact;this.fix=fix;this.alternative=alternative;this.example=example;this.check=check;
        }
    }
    private static final Map<String,Rule> RULES=new LinkedHashMap<>();
    static {
        add("WEAK_DIGEST","MEDIUM","CWE-328",EvidenceType.DECLARATION,"Java JCA / MessageDigest","MD5/SHA-1 명시 사용 후보","보안 용도에서 충돌 저항성 부족","목적에 적합한 안전한 해시 사용","비보안 체크섬이면 보안 처리와 분리","MessageDigest.getInstance(\"SHA-256\")","사용 목적 확인. 비밀번호는 별도 비밀번호 해시 알고리즘 필요");
        add("WEAK_CIPHER","HIGH","CWE-327",EvidenceType.DECLARATION,"Java JCE / Cipher","DES/3DES/RC4/ECB 또는 모드 미지정 AES 암호 변환 선언 후보 (provider 기본값 미확인)","기밀성 저하 가능","검증된 인증 암호 및 키 관리 사용","기존 암호문 마이그레이션 계획 수립","Cipher.getInstance(\"AES/GCM/NoPadding\")","고유 nonce, 키 관리, 인증 태그 및 호환성 검증");
        add("CRYPTO_FIXED_KEY","HIGH","CWE-321",EvidenceType.DECLARATION,"Java JCE / SecretKeySpec","표준 SecretKeySpec 생성자에 직접 고정 바이트 배열 또는 문자열 리터럴 변환 전달 (값 비출력)","암호화 키가 코드·배포물에서 재현되거나 공유될 위험","독립적인 비밀관리 및 안전한 키 생성·주입 사용","개발 합성 키는 테스트 범위에 격리하고 실제 키와 분리","보호된 키 공급원에서 읽은 바이트 배열로 SecretKeySpec 생성","실제 사용 목적·키 출처·공개 여부·교체 계획 확인");
        add("CRYPTO_FIXED_IV","HIGH","",EvidenceType.DECLARATION,"Java JCE / IvParameterSpec, GCMParameterSpec","표준 IvParameterSpec 또는 GCMParameterSpec에 직접 고정 바이트 배열 전달 (값 비출력)","같은 키에서 IV/nonce 재사용 시 암호 모드에 따라 기밀성·무결성 저하 위험","암호 모드에 맞는 예측 불가능성 또는 유일성이 보장되는 IV/nonce 적용","검증된 암호 API의 자동 생성 기능 또는 충돌 방지 전략 사용","암호 모드의 요구사항에 맞게 생성한 IV/nonce를 암호문과 함께 관리","암호화/복호화 모드·동일 키 재사용·실제 IV/nonce 생성 및 보존 정책 확인");
        add("SECRET_HARDCODE","HIGH","CWE-798",EvidenceType.DECLARATION_OR_CONFIGURATION,"Java source and supported Spring Boot settings","비밀 관련 이름에 문자열 리터럴 대입 후보 (값 비출력)","소스 또는 배포물에 비밀 노출 가능","비밀 관리 서비스 또는 보호된 실행 환경에서 주입","개발용 합성 값은 테스트 전용 파일로 분리","System.getenv(\"APP_SECRET\")","실제 비밀인지 확인하고 이미 노출된 키는 교체; 환경변수 접근 통제 확인");
        add("RANDOM_WEAK","MEDIUM","CWE-338",EvidenceType.DECLARATION,"Java / java.util.Random","java.util.Random 사용 후보; 보안 목적 미확인","보안 토큰에 사용 시 예측 가능","보안 목적에는 SecureRandom 사용","비보안 시뮬레이션은 분리","new java.security.SecureRandom()","실제 사용 목적 및 시드 관리 확인");
        add("DESERIALIZATION","HIGH","CWE-502",EvidenceType.DECLARATION,"Java Serialization / ObjectInputStream","ObjectInputStream 생성 후보; 입력 출처 및 필터 미확인","신뢰하지 않는 역직렬화 입력의 위험","신뢰하지 않는 Java 직렬화 입력을 피함","필요 시 엄격한 허용 타입/크기 제한 및 격리","검증된 DTO 기반 데이터 형식으로 대체","스트림 원천, 허용 타입, 필터 및 런타임 버전 확인");
        add("COMMAND_EXEC","HIGH","CWE-78",EvidenceType.DECLARATION,"Java / Runtime, ProcessBuilder","Runtime.exec/ProcessBuilder 호출 후보; 인자 흐름 미확인","비신뢰 입력이 명령에 반영될 위험","외부 명령 대신 표준 라이브러리 사용","고정 실행 파일과 허용 목록 인자, 최소 권한","고정된 명령 및 검증된 독립 인자 사용","입력 출처·셸 사용·옵션 주입 여부 확인");
        add("XML_EXTERNAL","HIGH","CWE-611",EvidenceType.DECLARATION,"Java JAXP / XML parser features","XML 파서의 외부 엔티티/DTD 허용 설정 후보","외부 자원 접근 및 정보 노출 가능","외부 엔티티와 DTD 처리 차단","업무상 필요한 XML은 검증된 로컬 자원만 허용","factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true)","파서 구현별 옵션 지원 및 실패 시 중단 확인");
        add("HTTP_CLEAR","MEDIUM","CWE-319",EvidenceType.DECLARATION,"Java URL and supported HTTP clients","HTTP URL 객체 생성 또는 표준 HTTP 호출의 평문 주소 선언 후보; 실제 송신 미확인","평문 통신에서 데이터 노출 가능","HTTPS 및 정상 인증서 검증 적용","시험용 로컬 환경은 운영 설정과 분리","HTTPS 테스트 주소 및 정상 TLS 검증 사용","실제 네트워크 경로와 전송 데이터 확인");
        add("TLS_LEGACY_PROTOCOL","HIGH","CWE-326",EvidenceType.DECLARATION,"Java JSSE / SSLContext","표준 SSLContext의 구형 SSL/TLS 프로토콜 명시 사용 후보","구형 프로토콜 사용 시 통신 보호 약화 가능","지원되는 안전한 TLS 프로토콜과 검증된 기본 설정 사용","레거시 연계는 별도 격리 및 교체 계획 수립","SSLContext.getInstance(\"TLS\")","실제 활성 프로토콜·암호 스위트·인증서 검증과 호환성 확인");
        add("PRIVACY_LOG","HIGH","CWE-532",EvidenceType.FLOW,"SLF4J, Log4j, Java Util Logging","보호정보 후보 요청값이 로그 인자로 직접 전달되는 구문","로그 접근자에게 정보가 노출될 가능성","불필요한 보호정보 로그 제거","업무상 필요하면 검증된 마스킹 및 접근 제어","logger.info(\"요청 처리 완료\")","로깅 레벨·실제 출력값·필드 분류 및 보존 정책 확인");
        add("SQL_DYNAMIC","HIGH","CWE-89",EvidenceType.DECLARATION,"MyBatis / text substitution","MyBatis 문자열 치환 후보; 외부 입력 출처 미확인","외부 입력 치환 시 SQL 구조 변경 가능","값은 파라미터 바인딩 적용","식별자는 허용 목록과 고정 분기 사용","WHERE ID = #{id}","입력 출처 및 식별자 허용 목록 검증");
        add("CONFIG_DEBUG","MEDIUM","CWE-215",EvidenceType.CONFIGURATION,"Spring Boot / error and debug settings","디버그 또는 상세 오류 노출 설정 후보","내부 구조·진단 데이터 노출 가능","운영 환경의 디버그 및 상세 오류 노출 비활성화","개발 프로필에 한정하고 접근 제한","server.error.include-stacktrace=never","유효 프로필·오류 응답 및 로그 접근 확인");
        add("CONFIG_ACTUATOR","HIGH","CWE-749",EvidenceType.CONFIGURATION,"Spring Boot Actuator","관리 엔드포인트 전체 노출 설정 후보","관리 정보·기능의 비인가 접근 가능","필요한 관리 엔드포인트만 허용","별도 관리망 및 강한 인증·인가 적용","management.endpoints.web.exposure.include=health","실제 관리 포트·보안 필터·노출 엔드포인트 확인");
        add("CONFIG_TLS","HIGH","CWE-295",EvidenceType.CONFIGURATION,"HTTP client TLS settings","TLS 인증서 검증을 무시하는 설정 후보","중간자 공격으로 정보 노출 가능","서버 인증서 및 호스트 이름 검증 활성화","사설 CA를 신뢰 저장소에 등록","feign.httpclient.disable-ssl-validation=false","사용 중인 클라이언트와 유효 프로필의 실제 검증 설정 확인");
        add("TLS_HOSTNAME_ACCEPT_ALL","HIGH","CWE-295",EvidenceType.DECLARATION,"Java JSSE / HostnameVerifier","표준 HostnameVerifier.verify의 본문이 검증 없이 항상 true를 반환함","이 검증기를 사용하면 호스트 이름 불일치가 허용될 수 있음","기본 호스트 이름 검증기를 사용하고 우회 구현 제거","사설 CA·테스트 인증서도 정상 호스트 이름 및 신뢰 체인으로 검증","HttpsURLConnection.getDefaultHostnameVerifier()","호스트 불일치 인증서 거부 및 실제 검증기 등록 여부 확인");
        add("TLS_TRUST_EMPTY","HIGH","CWE-295",EvidenceType.DECLARATION,"Java JSSE / X509TrustManager","표준 X509TrustManager 인증서 검증 메서드의 본문이 비어 있음","이 신뢰 관리자를 사용하면 인증서 체인 검증이 생략될 수 있음","표준 TrustManagerFactory 기반 검증 사용","신뢰 저장소에 승인된 사설 CA를 등록","TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())","신뢰되지 않은 인증서 거부 및 실제 SSLContext 등록 여부 확인");
        add("SSRF_DESTINATION","HIGH","CWE-918",EvidenceType.FLOW,"Supported HTTP client destination arguments","요청 데이터가 알려진 HTTP 목적지 인자로 전달되는 정적 경로; 허용 목록 검증 미확인","공격자가 제어하는 목적지라면 내부 서비스 접근 위험","고정된 목적지 또는 승인된 호스트/스킴/포트만 허용","별도 송신 프록시와 네트워크 접근 제한","고정된 서비스 주소와 검증된 개별 요청 파라미터 사용","DNS/리다이렉트/IP 및 실제 목적지 통제 확인");
        add("SQL_INPUT","HIGH","CWE-89",EvidenceType.FLOW,"JDBC, Spring JDBC, MyBatis","요청 데이터가 SQL 텍스트 인자로 직접 전달되는 정적 경로; 바인딩 및 검증 미확인","입력이 SQL 구조를 제어할 경우 비인가 조회·변경 위험","SQL 구조를 고정하고 외부 입력은 파라미터로 바인딩","동적 식별자가 필요하면 엄격한 허용 목록 적용","jdbcTemplate.queryForObject(\"SELECT NAME FROM MEMBER WHERE ID = ?\", String.class, id)","실제 SQL 조립 및 드라이버 바인딩, 권한 범위 확인");
        add("XSS_HTML_RETURN","HIGH","CWE-79",EvidenceType.FLOW,"Spring MVC / explicit HTML response","명시 text/html 응답 본문에 요청 문자열 원천이 직접 또는 해석된 경로로 반환되는 후보; 실제 렌더링 및 문맥별 인코딩 미확인","브라우저가 신뢰하지 않는 입력을 HTML로 해석할 경우 스크립트 실행 위험","HTML 문맥에 맞는 검증된 출력 인코딩 또는 안전한 템플릿 사용","HTML이 필요하지 않으면 명시 text/plain 또는 JSON 응답 사용 및 콘텐츠 타입 검증","안전한 템플릿의 자동 이스케이프 기능 사용","실제 콘텐츠 타입·브라우저 렌더링·출력 문맥·인코딩 및 음성 테스트 확인");
        add("PRIVACY_FILE","HIGH","CWE-312",EvidenceType.FLOW,"Java I/O and NIO / file contents","분류된 보호정보 원천이 명시 파일 내용 인자로 전달되는 후보; 저장 결과 및 보호조치 미확인","파일 접근자에게 보호정보가 노출될 가능성","불필요한 보호정보 저장 제거 및 필요한 경우 검증된 보호조치 적용","저장 위치 접근 통제·보존 기간·최소 수집 및 삭제 정책 적용","필요한 최소 필드만 검증된 보호 처리 후 저장","파일 실제 내용·권한·보존 정책·분류 근거 및 보호 효과 확인");
        add("PRIVACY_MESSAGE","HIGH","CWE-201",EvidenceType.FLOW,"Supported Java messaging clients","분류된 보호정보가 메시지 본문 인자 후보로 전달됨; 실제 브로커·직렬화·보호 미확인","브로커 및 구독자에게 불필요한 정보가 노출될 가능성","업무상 필요한 최소 필드만 발행하고 보호조치 적용","토픽 접근 통제·보존 기간·메시지 보호 및 구독자 검증","최소 정보의 합성 DTO를 검증된 보호 처리 후 발행","메시지 실제 직렬화·전송 설정·구독 권한·재처리 및 보존 정책 확인");
        add("PRIVACY_CACHE","HIGH","CWE-312",EvidenceType.FLOW,"Supported Java cache clients","분류된 보호정보가 캐시 값 인자 후보로 전달됨; 실제 저장·보호 미확인","캐시 접근자나 공유 캐시를 통해 정보가 노출될 가능성","불필요한 보호정보 캐시 제거 및 필요한 경우 검증된 보호 처리","캐시 접근 통제·TTL·격리 및 무효화 정책 적용","업무에 필요한 최소 필드를 제한된 기간 동안 보호 처리 후 캐시","실제 캐시 구성·직렬화·접근 권한·TTL·저장 상태 확인");
        add("PATH_INPUT","HIGH","CWE-22",EvidenceType.FLOW,"Java I/O and NIO / path arguments","요청 데이터가 파일 접근 경로 인자로 전달되는 정적 후보; 허용 루트 및 검증 미확인","입력이 파일 위치를 제어하면 허용 범위 밖의 읽기/쓰기 위험","검증된 허용 루트 내부의 안전한 식별자만 사용","파일 저장소 식별자와 실제 경로를 분리하고 최소 권한 적용","허용된 파일 ID를 서버 내부 저장 경로로 매핑","정규화 경로·실제 파일 링크·디렉터리 경계 검증");
        add("COMMAND_INPUT","HIGH","CWE-78",EvidenceType.FLOW,"Java / Runtime, ProcessBuilder","요청 데이터가 명령 실행 또는 명령 구성 인자로 전달되는 정적 후보; 검증 미확인","명령 또는 인자 제어 시 비인가 프로세스 동작 위험","외부 명령 대신 표준 API를 사용하고 사용자 명령 입력을 제거","고정 실행 파일, 허용 인자, 제한 계정과 자원 한도","업무 코드별 고정된 내부 처리 함수 호출","실행 파일·인자 허용 목록과 셸 사용 여부 확인");
        add("API_CSRF_DISABLED","MEDIUM","CWE-352",EvidenceType.CORRELATION,"Spring Security / HttpSecurity and request mapping","표준 HttpSecurity CSRF 비활성 선언 후보; 세션·Cookie 인증 및 실제 필터 적용 미확인","브라우저가 자동 전송하는 인증정보를 사용하면 요청 위조 위험","세션 기반 브라우저 인증에는 CSRF 보호 유지","상태 없는 토큰 전용 API라면 인증 방식과 예외 범위를 검증","필요한 경로에만 검증된 보호 정책 적용","Cookie·세션 사용, 예외 경로와 상태 변경 요청의 위조 방지 검증");
        add("API_OBJECT_ACCESS","HIGH","CWE-639",EvidenceType.CORRELATION,"Spring request binding / mapped and positional SQL conditions","요청 식별자와 데이터 조회 조건이 연결된 정적 후보; 객체 접근 권한은 미확인","소유권 또는 업무 권한이 검증되지 않으면 타인의 데이터 접근 위험","서버에서 객체 소유권 및 권한을 검증","사용자 범위를 DB 조건에 포함하고 공통 인가를 적용","인증 주체에 허용된 객체만 조회하는 저장소 메서드 사용","업무 권한 정책·공통 인가·소유권 검증과 음성 테스트 확인");
        add("RATE_LIMIT","MEDIUM","CWE-770",EvidenceType.DECLARATION,"Local request limiting declarations","요청량 제한 선언 또는 외부 적용 범위 수동 점검","업무 정책에 비해 제한이 약하면 공유 자원 고갈 가능","엔드포인트와 호출 주체에 맞춘 요청 제한 적용","Gateway 제한과 서비스 자원 제한을 함께 검토","업무상 승인된 요청량과 초과 시 처리 방식을 정책으로 설정","실제 적용 경로·프록시·환경별 임계값·초과 응답 및 우회 경로 확인");
        add("API_EXCESS_DATA","MEDIUM","CWE-201",EvidenceType.CORRELATION,"Spring API response and protected field classification","응답에서 개인신용정보·민감정보·고유식별정보 분류 근거를 확인; 업무상 최소 제공 필요성 미확인","필요 이상의 보호정보 제공 가능성","업무에 필요한 응답 DTO와 필드 허용 목록 정의","권한별 응답 필드 분리 및 검증된 마스킹","외부 응답 전용 DTO로 최소 필드만 매핑","업무 목적·법적 근거·인가 및 실제 직렬화 결과 확인");
        add("API_MASS_ASSIGNMENT","HIGH","CWE-915",EvidenceType.DECLARATION,"Spring MVC / RequestBody and persistence entities","Entity 타입이 요청 Body 선언에 직접 사용됨; 실제 저장 경로·허용 필드 통제 미확인","클라이언트가 의도하지 않은 내부 속성에 값을 바인딩할 가능성","별도 입력 DTO와 명시적 필드 매핑 사용","서버 내부에서 권한별 변경 가능 필드를 검증","요청 전용 DTO의 허용 필드만 Entity에 반영","직렬화 제외 설정·저장 경로·권한별 변경 필드 확인");
        add("SESSION_COOKIE","MEDIUM","",EvidenceType.CONFIGURATION,"Spring Boot / session cookie settings","세션 쿠키 Secure 또는 HttpOnly 비활성화 선언 후보","인증 쿠키의 노출 위험 증가 가능","HTTPS 환경에서 Secure 및 HttpOnly 활성화","개발 환경은 운영 프로필과 분리","server.servlet.session.cookie.secure=true\nserver.servlet.session.cookie.http-only=true","실제 응답 Set-Cookie 속성 및 인증 방식 확인");
        add("FILE_UPLOAD","HIGH","CWE-434",EvidenceType.DECLARATION,"Spring / MultipartFile","표준 MultipartFile.transferTo 호출 선언 후보; 업로드 검증 및 저장 범위 미확인","파일 유형·크기·저장 경로 통제가 부족하면 비인가 파일 저장 위험","파일 크기와 허용 유형을 검증하고 서버 생성 식별자로 격리 저장","업로드 저장소 실행 권한 차단 및 검사 절차 적용","허용 크기·유형 검증 후 서버 생성 경로에 저장","파일 원천·실제 검증·저장 경계 및 음성 테스트 확인");
        add("ERROR_LEAK","MEDIUM","CWE-209",EvidenceType.DECLARATION,"Spring MVC / exception handlers","명시 예외 처리 메서드에서 예외 메시지 직접 반환 후보","내부 오류·구현 정보 노출 가능성","외부 응답에 고정 오류 코드와 안전한 메시지 사용","상세 원인은 접근 제어된 로그에 별도로 기록","return ResponseEntity.badRequest().body(\"요청 처리 실패\");","실제 예외 메시지·응답 매체·예외 처리 적용 여부 확인");
        add("PRIVACY_TRANSFER","HIGH","CWE-201",EvidenceType.FLOW,"Supported HTTP request bodies","보호정보가 지원 HTTP 요청 본문 인자에 원본 또는 인코딩/복호화 상태로 도달하는 후보","불필요한 데이터 제공 또는 보호 미흡 가능성","업무 목적에 필요한 최소 필드 및 검증된 보호 적용","송신 권한·수신 주체·보존 기간·전송 구간 통제 확인","필요한 최소 필드로 구성한 송신 전용 DTO 사용","실제 요청 내용·데이터 보호 정책·수신 권한·TLS 및 업무 목적 확인");
        add("CORS_OPEN","MEDIUM","CWE-942",EvidenceType.DECLARATION,"Spring MVC / CrossOrigin","명시 CrossOrigin의 전체 출처 허용 선언 후보; 실제 정책·credentials 미확인","업무상 허용하지 않은 출처의 브라우저 접근 또는 설정 충돌 가능","필요한 신뢰 출처만 명시 허용","공개 API는 인증된 API와 분리하고 전역 정책·우선순위 검증","@CrossOrigin(origins = \"https://trusted.example\")","실제 preflight·credentials·출처·전역 CORS 설정 검증");
        add("RESOURCE_LEAK","MEDIUM","CWE-772",EvidenceType.DECLARATION,"Java I/O / local resource lifetime","직접 생성한 파일 자원의 단순 지역 경로에서 close 또는 자원 관리 구문 미검출","파일 핸들 누적 또는 자원 고갈 가능","try-with-resources로 자원 수명 관리","소유권과 종료 책임을 명시하고 예외 경로 검증","try (InputStream in = new FileInputStream(path)) { /* 처리 */ }","실제 자원 소유권·예외 및 조기 종료 경로 확인");
        add("SQL_UNBOUNDED","HIGH","CWE-20",EvidenceType.DECLARATION,"Structured SQL and JPQL / update and delete","WHERE 없는 변경 SQL 선언 후보","의도하지 않은 대량 데이터 변경 가능","업무 식별자 조건 및 권한 확인 적용","의도된 일괄 작업이면 승인·범위 제한·복구 검증","UPDATE MEMBER SET STATUS = #{status} WHERE ID = #{id}","업무상 일괄 처리 의도·트랜잭션·영향 행 확인");
        add("API_AUTH_MISSING","MEDIUM","CWE-306",EvidenceType.CORRELATION,"Local OpenAPI or Swagger and Spring Security","문서의 인증 요구와 소스의 공개 인가 선언이 다른 수동 검토 후보",
                "인증이 필요한 기능이라면 비인가 호출 가능성","의도한 인증 요구와 최초 적용 필터·인가 정책을 일치시킴",
                "공개 API라면 공개 사유를 기록하고 명세와 예외 범위를 맞춤",
                "보호 경로와 공개 경로를 각각 명시하고 적용 순서를 검증",
                "Gateway·필터 체인 순서·프로필·메서드 통제 및 인증 없는 테스트 요청의 거부 여부 확인");
        add("API_AUTHZ","MEDIUM","CWE-863",EvidenceType.CORRELATION,"Spring Security / filter and method access declarations","필터의 공개 경로에 권한을 요구하는 메서드 선언이 연결됨",
                "메서드 인가가 활성화되지 않으면 의도한 접근 제한이 적용되지 않을 가능성",
                "메서드 인가의 활성 조건과 필터 정책을 확인하고 권한 요구를 명시함",
                "공개 필터 경로가 필요한 경우 검증된 메서드 인가 적용 여부를 별도 시험",
                "테스트 사용자 권한별로 같은 소스 경로의 접근 정책을 검증",
                "의도된 계층별 차이, 프로필, 기본 Chain 및 메서드 보안 활성 상태 확인");
        add("API_VALIDATION","LOW","CWE-20",EvidenceType.CORRELATION,"Spring MVC / Jakarta or Javax Validation","검증 제약이 선언된 요청 DTO에 명시적인 바인딩 검증 선언 미확인",
                "바인더나 서비스 검증이 없다면 선언된 제약을 위반하는 값이 전달될 가능성",
                "요청 제약과 일치하는 검증 경계를 명시하고 예외 응답을 확인",
                "공통 바인더나 서비스 검증이 활성화된 경우 해당 실행 근거 보존",
                "요청 DTO 제약과 바인딩 검증 선언을 함께 적용",
                "커스텀 바인더, 그룹 및 실제 제약 위반 요청의 처리 확인");
        add("PRIVACY_STORAGE","LOW","CWE-312",EvidenceType.CORRELATION,"JDBC and MyBatis / bound SQL write columns","평문 근거가 있는 보호정보 원천이 SQL 저장 인자에 도달함",
                "컬럼의 접근 통제나 보호 정책이 충분하지 않으면 저장 데이터 노출 가능성",
                "저장 필요성·분류·보호 정책을 확인하고 필요한 경우 검증된 컬럼 보호를 적용",
                "보관 최소화, 접근 통제, 감사 및 분리 저장의 적용 범위를 확인",
                "업무에 필요한 컬럼만 권한 검증 후 저장",
                "실제 저장 형식, DB 암호화·보관 정책 및 접근 감사가 동작하는지 확인");
    }
    /** 카탈로그 등록 순서를 결정적으로 유지한다. */
    private static void add(String id,String severity,String cwe,EvidenceType evidenceType,String technology,String reason,
                            String impact,String fix,String alternative,String example,String check){
        RULES.put(id,new Rule(id,severity,cwe,evidenceType,technology,reason,impact,fix,alternative,example,check));
    }
    private SecurityRules(){}
    /** 검증된 규칙 ID인지 확인한다. */
    public static boolean exists(String id){return RULES.containsKey(id);}
    /** 카탈로그 기본 위험도를 반환한다. */
    public static String severity(String id){Rule r=RULES.get(id);if(r==null)throw new IllegalArgumentException("규칙 ID 오류");return r.severity;}
    /** 지원된 후보 규칙만 사용자에게 표시한다. */
    public static List<String> descriptions(){List<String> out=new ArrayList<>();for(Rule r:RULES.values())out.add(r.id+" / "+r.severity+" / "+r.cwe+" / "+r.reason);return out;}
    /** 설정된 사용자 규칙도 원문 조건값/가이드 비밀을 노출하지 않는 카탈로그로 표시한다. */
    public static List<String> descriptions(io.javaapplicationanalyzer.config.Settings settings){
        return descriptions(settings,java.util.function.UnaryOperator.identity());
    }
    /** 표시 번역은 내장 설명에만 적용하고 사용자가 작성한 문구는 그대로 보존한다. */
    public static List<String> descriptions(Settings settings,java.util.function.UnaryOperator<String> display){
        List<String> out=new ArrayList<>();
        for(Rule r:RULES.values())out.add(r.id+" / "+settings.severity(r.id)+" / "+r.cwe+" / "+display.apply(r.reason)+(settings.enabled(r.id)?"":" / disabled"));
        for(io.javaapplicationanalyzer.config.Settings.SecurityRule rule:settings.securityRules.values())
            out.add(rule.id+" / "+settings.severity(rule.id)+" / USER_POLICY / "+rule.kind+" / "+safeGuide(rule.reason)+(settings.enabled(rule.id)?"":" / disabled"));
        return out;
    }
    /** 공통 카탈로그의 검출 근거, 해석 한계, 개선 지식을 구조화한다. */
    public static List<Map<String,Object>> details(Settings settings,java.util.function.UnaryOperator<String> display){
        List<Map<String,Object>> result=new ArrayList<>();
        for(Rule rule:RULES.values())result.add(ruleDetails(rule,settings,display));
        for(Settings.SecurityRule rule:settings.securityRules.values()){
            Rule custom=new Rule(rule.id,rule.severity,"USER_POLICY",safeGuide(rule.reason),safeGuide(rule.impact),
                    safeGuide(rule.fix),safeGuide(rule.alternative),safeGuide(rule.example),safeGuide(rule.check));
            Map<String,Object> entry=ruleDetails(custom,settings,java.util.function.UnaryOperator.identity());
            entry.put("declarationKind",rule.kind);
            result.add(entry);
        }
        return result;
    }
    private static Map<String,Object> ruleDetails(Rule rule,Settings settings,java.util.function.UnaryOperator<String> display){
        Map<String,Object> entry=new LinkedHashMap<>();
        entry.put("id",rule.id);
        entry.put("title",rule.id.replace('_',' '));
        entry.put("defaultSeverity",rule.severity);
        entry.put("effectiveSeverity",settings.severity(rule.id));
        entry.put("enabled",settings.enabled(rule.id));
        entry.put("evidenceType",rule.evidenceType.name());
        entry.put("technology",rule.technology);
        entry.put("runtimeVersion","UNVERIFIED");
        entry.put("detection",display.apply(rule.reason));
        entry.put("impact",display.apply(rule.impact));
        entry.put("fix",display.apply(rule.fix));
        entry.put("alternative",display.apply(rule.alternative));
        entry.put("example",display.apply(rule.example));
        entry.put("reviewAndVerification",display.apply(rule.check));
        entry.put("standards",standards(rule));
        return entry;
    }
    private static List<String> standards(Rule rule){
        if(!rule.cwe.startsWith("CWE-"))return Collections.emptyList();
        List<String> standards=new ArrayList<>();
        standards.add("Common Weakness Enumeration (CWE) 5.0 / "+rule.cwe);
        if(rule.id.equals("API_OBJECT_ACCESS"))standards.add("OWASP API Security Top 10 2023 / API1:2023");
        if(rule.id.equals("API_AUTH_MISSING"))standards.add("OWASP API Security Top 10 2023 / API2:2023");
        if(rule.cwe.equals("CWE-89")){
            standards.add("CERT Oracle Secure Coding Standard for Java 1.0 (2011) / IDS00-J");
            standards.add("KISA 소프트웨어 개발보안 가이드 (2021-12-29) / SQL 삽입");
        }
        if(rule.id.equals("API_AUTHZ"))standards.add("KISA 소프트웨어 개발보안 가이드 (2021-12-29) / 부적절한 인가");
        return standards;
    }
    /** 원문 비밀값 없이 개별 이슈와 조치의 대응을 생성한다. */
    /** 간결한 업무 표시명은 규칙 ID와 분리하고 원래 기준 및 판단 상태는 상세 결과에 보존한다. */
    public static String businessCaption(String id,boolean english){
        switch(id){
            case "API_CSRF_DISABLED":return english?"CSRF protection for session-based changes":"세션 인증 변경 요청의 CSRF 보호";
            case "API_OBJECT_ACCESS":return english?"Evidence of object ownership checks":"요청 대상의 객체 소유권 검증";
            case "API_EXCESS_DATA":return english?"Minimum disclosure of protected response data":"응답 보호정보 최소 제공";
            case "API_AUTHZ":return english?"Effective access restrictions":"접근 권한 적용 조건";
            case "API_AUTH_MISSING":return english?"Authentication requirements in source and specification":"소스와 명세의 인증 요구 일치 여부";
            case "SQL_INPUT":return english?"Validation of values reaching SQL":"SQL에 전달되는 입력 검증";
            case "SQL_UNBOUNDED":return english?"Scope of SQL updates or deletes":"SQL 수정·삭제 범위 제한";
            case "HTTP_CLEAR":return english?"Cleartext HTTP transmission":"평문 HTTP 전송";
            case "FILE_UPLOAD":return english?"Uploaded file validation":"업로드 파일 검증";
            case "PATH_INPUT":return english?"File path confinement":"파일 접근 경로 제한";
            case "PRIVACY_LOG":return english?"Protection of personal data in logs":"로그의 개인정보 보호";
            default:
                Rule rule=RULES.get(id);
                if(rule==null)return english?"Configured security rule match":"설정한 사용자 보안 규칙의 일치 조건";
                return english?rule.technology:rule.reason;
        }
    }
    static SemanticEntry candidateEntry(String rule,String location,String discriminator){return candidateEntry(rule,location,discriminator,FindingScope.UNKNOWN);}
    /** 지원된 정적 조건 전체가 충족된 경우에만 호출한다. 실제 운영의 악용 가능성을 보장하지 않는다. */
    static SemanticEntry candidateEntry(String rule,String location,String discriminator,FindingScope scope){return issue(rule,location,discriminator,false,scope);}
    static SemanticEntry candidateEntry(String rule,String location,String discriminator,FindingScope scope,String standard,String reason){
        Rule base=Objects.requireNonNull(RULES.get(rule));
        Rule specific=new Rule(base.id,base.severity,standard,base.evidenceType,base.technology,reason,base.impact,base.fix,base.alternative,base.example,base.check);
        return issue(specific,location,discriminator,false,scope,"");
    }
    static SemanticEntry confirmed(String rule,String location,String discriminator,FindingScope scope){return issue(rule,location,discriminator,true,scope);}
    /** API별 SQL 흐름 이슈를 SQL 전역 이슈로 승격하지 않고 실제 선언 범위만 연결한다. */
    static SemanticEntry sqlCandidate(String rule,String location,String discriminator,FindingScope scope,String sqlId){return issue(rule,location,discriminator,false,scope,sqlId);}
    private static SemanticEntry issue(String rule,String location,String discriminator,boolean confirmed,FindingScope scope){return issue(rule,location,discriminator,confirmed,scope,"");}
    private static SemanticEntry issue(String rule,String location,String discriminator,boolean confirmed,FindingScope scope,String sqlId){return issue(Objects.requireNonNull(RULES.get(rule)),location,discriminator,confirmed,scope,sqlId);}
    private static SemanticEntry issue(Rule r,String location,String discriminator,boolean confirmed,FindingScope scope,String sqlId){String rule=r.id;String stableLocation=location.replaceFirst("(?<=\\.java):[0-9]+$", "").replaceFirst(" / 라인 [0-9]+ / "," / ");String id=StableId.of("SEC",stableLocation,rule,discriminator);SemanticEntry row=new SemanticEntry(id,"UNLINKED","보안 진단",new FindingFact(id,rule,r.severity,location,confirmed,scope,sqlId));row.put("ISSUES",id+" / "+r.id+" / "+(confirmed?"확인":"의심")+" / "+r.severity);row.put("REASONS",id+": "+r.reason);row.put("IMPACTS",id+": "+r.impact);row.put("FIXES",id+": "+r.fix);row.put("ALTERNATIVES",id+": "+r.alternative);row.put("SAFE_EXAMPLES",id+": "+r.example);row.put("CHECKS",id+": "+r.check);for(String standard:standards(r))row.add("STANDARDS",id+": "+standard);row.evidence(scope.file,location+scope.displaySuffix());row.confidence(confirmed?Confidence.CONFIRMED:Confidence.INFERRED,confirmed?"정적 결함 조건 충족; 실제 적용 여부 미확인":"위험 패턴 후보; 실제 취약 경로 미확인");row.put(confirmed?"FINDING_YNU":"SUSPECT_YNU","Y");row.put("MAX_SEVERITY",r.severity);row.put("MANUAL_YN","Y");return row;}
    /** 사용자 정책은 확인 취약점이 아니라 선언형 위험 후보로만 게시한다. */
    static SemanticEntry customCandidate(io.javaapplicationanalyzer.config.Settings.SecurityRule rule,String location,String discriminator,FindingScope scope){
        Rule custom=new Rule(rule.id,rule.severity,"USER_POLICY",safeGuide(rule.reason),safeGuide(rule.impact),safeGuide(rule.fix),safeGuide(rule.alternative),safeGuide(rule.example),safeGuide(rule.check));
        return issue(custom,location,discriminator,false,scope,"");
    }
    private static String safeGuide(String text){String safe=JavaSourceAnalyzer.safeDescription(text);return safe.isEmpty()?"사용자 정책 안내 비출력 — 원본 설정 확인":safe;}
    /** 동일 이슈를 여러 API에 연결하되 개별 API 안에서는 중복되지 않게 한다. */
    static void link(SemanticEntry target,SemanticEntry issue){
        // SQL·서비스처럼 이미 여러 이슈를 보유한 행을 전달할 때는 개별 이슈로 병합한다.
        if(!issue.issueRecords.isEmpty()&&issue!=target){for(SemanticEntry child:issue.issueRecords.values())link(target,child);return;}
        if(issue.finding==null)return;String id=issue.finding.id;if(!target.issueIds.add(id))return;
        target.issueRecords.put(id,issue);target.evidenceFiles.addAll(issue.evidenceFiles);for(String key:Arrays.asList("ISSUES","REASONS","IMPACTS","FIXES","ALTERNATIVES","SAFE_EXAMPLES","CHECKS","STANDARDS","EVIDENCE"))target.add(key,issue.get(key));target.put(issue.confirmedIssue?"FINDING_YNU":"SUSPECT_YNU","Y");if(rank(issue.finding.severity)>rank(target.get("MAX_SEVERITY")))target.put("MAX_SEVERITY",issue.finding.severity);
    }
    /** 개별 범위의 정책 평가 결과. 원본 결함과 활성/예외/만료를 독립적으로 보존한다. */
    public static final class PolicyDecision {
        public final String findingId, severity, scopeId;
        public final boolean confirmed, active, expired, conflict;
        public final Set<String> matched;
        private PolicyDecision(String id,String severity,String scope,boolean confirmed,boolean active,boolean expired,boolean conflict,Set<String> matched){
            this.findingId=id;this.severity=severity;this.scopeId=scope;this.confirmed=confirmed;this.active=active;this.expired=expired;this.conflict=conflict;this.matched=Collections.unmodifiableSet(new TreeSet<>(matched));
        }
    }
    /** 원본 이슈를 유지하고 예외·위험도 정책을 별도 기록한다. 중복 적용은 활성 상태로 보수적으로 유지한다. */
    static List<PolicyDecision> policy(SemanticEntry row,io.javaapplicationanalyzer.config.Settings settings,java.time.LocalDate today){
        Map<String,SemanticEntry> records=findings(row);
        List<PolicyDecision> decisions=new ArrayList<>();String max="";int active=0,activeConfirmed=0,activeSuspected=0,expiredCount=0,conflicts=0;row.activeFindingSeverity="";
        for(Map.Entry<String,SemanticEntry> e:records.entrySet()){
            FindingFact finding=e.getValue().finding;String rule=finding.rule,id=finding.id;Set<String> sqlIds=sqlScopes(row,id);
            if(!finding.sqlId.isEmpty()&&row.relatedSql.containsKey(finding.sqlId))sqlIds.add(finding.sqlId);
            String severity=settings.severity(rule);int current=0;boolean expired=false;Set<String> matched=new TreeSet<>();
            if(!severity.equals(settings.defaultSeverity(rule)))row.add("POLICY",id+" / 위험도 재정의 "+settings.defaultSeverity(rule)+" → "+severity);
            for(io.javaapplicationanalyzer.config.Settings.ExceptionRule x:settings.exceptions){
                if(!PolicyMatcher.matches(x,finding,row.get("API_ID"),row.get("METHOD"),row.get("PATH"),sqlIds))continue;
                matched.add(x.id);boolean ended=x.expired(today);if(ended)expired=true;else current++;
                // 등록 사유에 섞인 민감값은 보고서로 복제하지 않는다.
                String safe=JavaSourceAnalyzer.safeDescription(x.reason);
                row.add("POLICY",id+" / 예외 "+x.id+" / "+x.type+" / "+(ended?"만료 — 활성 유지":"유효 — 원본 유지")+" / 만료 "+(x.expires==null?"미설정":x.expires)+" / 사유 "+(safe.isEmpty()?"보호 처리 — 원본 설정 확인":safe));
                // 승인자·등록자 값은 개인정보일 수 있으므로 존재 여부만 공개한다. 승인 문자열은 인증을 증명하지 않는다.
                if(!x.reference.isEmpty()||!x.registeredBy.isEmpty()||!x.approvedBy.isEmpty()) {
                    String ref=JavaSourceAnalyzer.safeDescription(x.reference);
                    row.add("POLICY",id+" / 예외 "+x.id+" / 참조 "+(x.reference.isEmpty()?"미설정":ref.isEmpty()?"보호 처리 — 원본 설정 확인":ref)+" / 등록자 "+(x.registeredBy.isEmpty()?"미설정":"지정됨")+" / 승인자 "+(x.approvedBy.isEmpty()?"미설정":"지정됨")+" / 문자열 등록 정보 — 실제 인증 미확인");
                }
            }
            boolean conflict=current>1,exempt=current==1;if(conflict){conflicts++;row.add("POLICY",id+" / 유효 예외 중복·충돌 — 활성 유지 / 설정 확인");}
            if(exempt)row.add("POLICY",id+" / 예외 적용 — 원본 유지");
            if(expired)expiredCount++;
            if(!exempt){active++;if(rank(severity)>rank(max))max=severity;if(finding.confirmed){activeConfirmed++;if(rank(severity)>rank(row.activeFindingSeverity))row.activeFindingSeverity=severity;}else activeSuspected++;}
            decisions.add(new PolicyDecision(id,severity,row.get("ENTRY_ID"),finding.confirmed,!exempt,expired,conflict,matched));
        }
        if(!records.isEmpty()){
            row.add("POLICY","원본 이슈 "+records.size()+" / 활성 이슈 "+active+" / 활성 확인 "+activeConfirmed+" / 활성 의심 "+activeSuspected+" / 예외 이슈 "+(records.size()-active)+" / 만료 예외 관련 이슈 "+expiredCount+" / 충돌 "+conflicts);
            row.remove("MAX_SEVERITY");row.put("MAX_SEVERITY",max.isEmpty()?"해당 없음 — 활성 이슈 없음":max);
            // 원본 건수와 유효 정책 위험도별 집계를 별도 정책 항목으로 보존한다.
            Map<String,Integer> groups=effectiveGroups(decisions);
            for(Map.Entry<String,Integer> g:groups.entrySet())row.add("POLICY","유효 위험도 "+g.getKey()+" "+g.getValue());
        }
        row.policyDecisions=Collections.unmodifiableList(new ArrayList<>(decisions));
        return row.policyDecisions;
    }
    /** 유효 집계는 표시 문자열이 아닌 평가 결과만 사용한다. */
    private static Map<String,Integer> effectiveGroups(List<PolicyDecision> decisions){Map<String,Integer> groups=new TreeMap<>();for(PolicyDecision d:decisions)groups.merge(d.severity+" / "+(d.active?"활성":"예외")+" / "+(d.confirmed?"확인":"의심"),1,Integer::sum);return groups;}
    /** 정책·집계·출력이 동일한 원본 이슈 집합을 사용한다. */
    static Map<String,SemanticEntry> findings(SemanticEntry row){
        Map<String,SemanticEntry> records=new LinkedHashMap<>(row.issueRecords);if(row.finding!=null)records.put(row.finding.id,row);return Collections.unmodifiableMap(records);
    }
    /** 실제 이슈가 포함된 SQL 범위만 제공한다. */
    private static Set<String> sqlScopes(SemanticEntry row,String findingId){
        Set<String> ids=new HashSet<>();String own=row.get("ENTRY_ID");
        if(own.startsWith("SQL-")&&row.issueRecords.containsKey(findingId))ids.add(own);
        for(Map.Entry<String,SemanticEntry> sql:row.relatedSql.entrySet())if(sql.getValue().issueRecords.containsKey(findingId))ids.add(sql.getKey());
        return ids;
    }
    /** 위험도 정렬과 집계에서 동일 순서를 사용한다. */
    private static int rank(String s){return Arrays.asList("","INFO","LOW","MEDIUM","HIGH","CRITICAL").indexOf(s);}
    /** 확인과 의심의 원본 고유 ID를 독립 집계한다. 미실행 규칙의 0건 또는 N은 생성하지 않는다. */
    static void summarize(SemanticEntry row){
        Map<String,Set<String>> findings=new TreeMap<>(),suspects=new TreeMap<>();
        for(SemanticEntry record:findings(row).values()){FindingFact finding=record.finding;(finding.confirmed?findings:suspects).computeIfAbsent(finding.severity,k->new HashSet<>()).add(finding.id);}
        row.remove("SEVERITY_COUNTS");int f=0,n=0;
        for(Map.Entry<String,Set<String>> e:findings.entrySet()){f+=e.getValue().size();row.add("SEVERITY_COUNTS","원본 "+e.getKey()+" 확인 "+e.getValue().size());}
        for(Map.Entry<String,Set<String>> e:suspects.entrySet()){n+=e.getValue().size();row.add("SEVERITY_COUNTS","원본 "+e.getKey()+" 의심 "+e.getValue().size());}
        for(Map.Entry<String,Integer> group:effectiveGroups(row.policyDecisions).entrySet())row.add("SEVERITY_COUNTS","유효 위험도 "+group.getKey()+" "+group.getValue());
        if(f>0){row.put("FINDING_COUNT",Integer.toString(f));row.put("FINDING_YNU","Y");}if(n>0){row.put("SUSPECT_COUNT",Integer.toString(n));row.put("SUSPECT_YNU","Y");}
        if(row.domain==SemanticEntry.Domain.API){
            List<String> reasons=new ArrayList<>();
            int severity=rank(row.get("MAX_SEVERITY"));
            if(f+n>0)reasons.add("최대 "+row.get("MAX_SEVERITY")+" / 확인 "+f+" / 검토 후보 "+n);
            for(String key:Arrays.asList("RES_CLEAR","DB_CLEAR","EXT_CLEAR"))if(row.get(key).equals("Y"))reasons.add(key+" 평문 후보");
            if(row.get("LOG_PRIV").equals("Y")||row.get("EXT_PRIV").equals("Y"))reasons.add("보호정보 목적지 확인");
            if(row.originFlowIncomplete||row.get("AUTHN").equals("U")||!row.items("DIAGNOSTICS").isEmpty())reasons.add("분석 한계 수동 확인");
            if(reasons.isEmpty())reasons.add("선언 및 실제 운영 조건 검토");
            row.put("PRIORITY",(severity>=4?1:f+n>0||reasons.stream().anyMatch(reason->reason.contains("평문 후보"))?2:3)
                    +" — "+String.join(" / ",reasons));
        }
    }
    /** 명시 정책 기준을 활성 확인 결함과만 비교한다. 부분 분석의 종료코드가 우선한다. */
    static boolean policyFailed(SemanticEntry row,String threshold){return !threshold.isEmpty()&&!row.activeFindingSeverity.isEmpty()&&rank(row.activeFindingSeverity)>=rank(threshold);}
    /** Independent rule catalog, including configured custom rules, in deterministic order. */
    static Set<String> catalogIds(io.javaapplicationanalyzer.config.Settings settings){
        Set<String> ids=new LinkedHashSet<>(RULES.keySet());ids.addAll(settings.securityRules.keySet());return Collections.unmodifiableSet(ids);
    }
    /** Rule outcomes and coverage are independent. Project evaluation includes all unique source findings. */
    static void evaluations(SemanticEntry row,io.javaapplicationanalyzer.config.Settings settings){evaluations(row,Collections.singletonList(row),settings);}
    static void evaluations(SemanticEntry row,Collection<SemanticEntry> scope,io.javaapplicationanalyzer.config.Settings settings){evaluations(row,scope,settings,Collections.emptyMap());}
    static void evaluations(SemanticEntry row,Collection<SemanticEntry> scope,io.javaapplicationanalyzer.config.Settings settings,Map<String,RuleScopeProof> proofs){
        Map<String,FindingFact> records=new LinkedHashMap<>();for(SemanticEntry member:scope)for(SemanticEntry record:findings(member).values())records.putIfAbsent(record.finding.id,record.finding);
        Map<String,Set<RuleEvaluationFact.Outcome>> outcomes=new LinkedHashMap<>();Map<String,List<String>> evidence=new LinkedHashMap<>();
        for(FindingFact f:records.values()){outcomes.computeIfAbsent(f.rule,k->EnumSet.noneOf(RuleEvaluationFact.Outcome.class)).add(f.confirmed?RuleEvaluationFact.Outcome.FINDING:RuleEvaluationFact.Outcome.SUSPECTED);evidence.computeIfAbsent(f.rule,k->new ArrayList<>()).add(f.id);}
        Map<String,RuleObservationFact> observed=new TreeMap<>();observed.putAll(row.ruleObservations);for(SemanticEntry member:scope)observed.putAll(member.ruleObservations);
        Map<String,List<String>> observationsByRule=new LinkedHashMap<>();
        for(RuleObservationFact fact:observed.values()){outcomes.computeIfAbsent(fact.ruleId,k->EnumSet.noneOf(RuleEvaluationFact.Outcome.class)).add(fact.outcome);observationsByRule.computeIfAbsent(fact.ruleId,k->new ArrayList<>()).add(fact.id);}
        Map<String,RuleSiteFact> siteIndex=new TreeMap<>(row.ruleSites);for(SemanticEntry member:scope)for(RuleSiteFact site:member.ruleSites.values())siteIndex.merge(site.id,site,RuleSiteFact::merge);
        Map<String,List<RuleSiteFact>> sitesByRule=new HashMap<>();for(RuleSiteFact site:siteIndex.values())sitesByRule.computeIfAbsent(site.ruleId,k->new ArrayList<>()).add(site);
        Set<String> ids=catalogIds(settings);List<RuleEvaluationFact> facts=new ArrayList<>();
        row.remove("RULE_RESULTS");
        for(String id:ids){
            boolean enabled=settings.enabled(id);Set<RuleEvaluationFact.Outcome> found=outcomes.getOrDefault(id,Collections.singleton(RuleEvaluationFact.Outcome.NOT_ANALYZED));
            List<RuleSiteFact> sites=sitesByRule.getOrDefault(id,Collections.emptyList());
            RuleScopeProof proof=proofs.get(id);
            Set<String> evaluatedIds=new TreeSet<>();for(RuleSiteFact site:sites)evaluatedIds.add(site.id);
            boolean complete=enabled&&proof!=null&&proof.enumerationComplete&&proof.expectedSiteIds.equals(evaluatedIds)&&sites.stream().allMatch(site->site.state==RuleSiteFact.State.EVALUATED);
            if(complete&&found.contains(RuleEvaluationFact.Outcome.NOT_ANALYZED))
                found=Collections.singleton(sites.isEmpty()?RuleEvaluationFact.Outcome.NOT_APPLICABLE:RuleEvaluationFact.Outcome.NOT_DETECTED);
            RuleEvaluationFact fact=new RuleEvaluationFact(id,!enabled?RuleEvaluationFact.Coverage.DISABLED:complete?RuleEvaluationFact.Coverage.COMPLETE:RuleEvaluationFact.Coverage.INCOMPLETE,found,evidence.getOrDefault(id,Collections.emptyList()),observationsByRule.getOrDefault(id,Collections.emptyList()),sites,settings.locked.contains(id),proof);facts.add(fact);
            row.add("RULE_RESULTS",renderEvaluation(fact,false));
        }
        row.ruleEvaluations=Collections.unmodifiableList(facts);
    }
    /** Localized presentation of typed status, without changing identifiers or original finding evidence. */
    public static String renderEvaluation(RuleEvaluationFact fact,boolean english){
        if(fact.coverage==RuleEvaluationFact.Coverage.DISABLED)return fact.ruleId+" / NOT_ANALYZED / "+(english?"Disabled by policy":"비활성 정책");
        if(fact.outcomes.contains(RuleEvaluationFact.Outcome.NOT_ANALYZED))return fact.ruleId+" / NOT_ANALYZED / "+(english?"Rule execution coverage for this scope is unverified":"범위별 규칙 실행 완전성 미확인");
        List<String> states=new ArrayList<>();for(RuleEvaluationFact.Outcome outcome:fact.outcomes)states.add(outcome.name());return fact.ruleId+" / "+String.join(",",states)+(fact.coverage==RuleEvaluationFact.Coverage.COMPLETE?(english?" / Enumerated static declaration scope; runtime unverified":" / 열거된 정적 선언 범위; 실제 동작 미확인"):fact.observationIds.isEmpty()?"":english?" / Static declaration only; runtime and full rule coverage unverified":" / 정적 선언 근거만 확인; 실제 동작 및 전체 규칙 범위 미확인");
    }

    public static Row candidate(String rule,String location,String discriminator){return candidate(rule,location,discriminator,FindingScope.UNKNOWN);}
    public static Row candidate(String rule,String location,String discriminator,FindingScope scope){return new LegacyRowBridge().exportRow(candidateEntry(rule,location,discriminator,scope));}
    public static void link(Row target,Row issue){LegacyRowBridge bridge=new LegacyRowBridge();List<SemanticEntry> entries=bridge.importRows(Arrays.asList(target,issue));link(entries.get(0),entries.get(1));bridge.sync();}
    public static List<PolicyDecision> policy(Row row,io.javaapplicationanalyzer.config.Settings settings,java.time.LocalDate today){LegacyRowBridge bridge=new LegacyRowBridge();List<PolicyDecision> result=policy(bridge.importRow(row),settings,today);bridge.sync();return result;}
    public static Map<String,Row> findings(Row row){Map<String,Row> records=new LinkedHashMap<>(row.issueRecords);if(row.finding!=null)records.put(row.finding.id,row);return Collections.unmodifiableMap(records);}
    public static void summarize(Row row){LegacyRowBridge bridge=new LegacyRowBridge();summarize(bridge.importRow(row));bridge.sync();}
    public static boolean policyFailed(Row row,String threshold){return !threshold.isEmpty()&&!row.activeFindingSeverity.isEmpty()&&rank(row.activeFindingSeverity)>=rank(threshold);}
    public static void evaluations(Row row,io.javaapplicationanalyzer.config.Settings settings){evaluations(row,Collections.singletonList(row),settings);}
    public static void evaluations(Row row,Collection<Row> scope,io.javaapplicationanalyzer.config.Settings settings){LegacyRowBridge bridge=new LegacyRowBridge();SemanticEntry target=bridge.importRow(row);evaluations(target,bridge.importRows(scope),settings);bridge.sync();}
}
