package io.javaapplicationanalyzer;

/** CLI와 보고서가 공유하는 제품 및 호환성 버전. */
public final class BuildInfo {
    /** 규칙 카탈로그 식별자. 기존 메타데이터 키의 호환 값을 겸한다. */
    public static final String REVISION="r55";
    /** 기존 출력 계약을 유지하며 선택적 구조화 근거를 추가한다. */
    public static final String REPORT_SCHEMA="r9";
    private BuildInfo() { }
    /** JAR manifest의 제품 버전을 읽고 클래스 직접 실행에도 같은 예비 버전을 사용한다. */
    public static String version() {
        String version=BuildInfo.class.getPackage().getImplementationVersion();
        return version==null?"0.1.0":version;
    }
    /** 사용자가 산출물과 실행 도구의 버전을 직접 비교할 수 있는 표시 문자열이다. */
    public static String label(){return version();}
}
