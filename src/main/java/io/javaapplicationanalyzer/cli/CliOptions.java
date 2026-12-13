package io.javaapplicationanalyzer.cli;

import java.io.PrintWriter;
import java.util.*;

/** CLI 별칭과 도움말의 공통 계약. 외부 파서 없이 긴 옵션과 짧은 옵션을 동일하게 처리한다. */
final class CliOptions {
    private static final Map<String,String> ALIASES;
    private static final Set<String> VALUE_OPTIONS=Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "--source","--output","--base-url","--format","--report","--encoding","--profile",
            "--config","--global-config","--fail-on","--verify-report","--console-encoding")));
    static {
        Map<String,String> aliases=new LinkedHashMap<>();
        aliases.put("-h","--help"); aliases.put("-v","--version"); aliases.put("-s","--source");
        aliases.put("-o","--output"); aliases.put("-b","--base-url"); aliases.put("-f","--format");
        aliases.put("-r","--report"); aliases.put("-e","--encoding"); aliases.put("-p","--profile");
        aliases.put("-c","--config"); aliases.put("-n","--dry-run");
        ALIASES=Collections.unmodifiableMap(aliases);
    }
    private CliOptions() { }

    /**
     * 키에만 별칭을 적용한다. 옵션 값 누락 시 다음 옵션을 경로로 오인하지 않는다.
     * @param args 셸이 이미 분리한 인자 배열
     * @return 기존 긴 옵션 검증기로 전달할 새 배열
     * @throws IllegalArgumentException 옵션 값이 비어 있거나 다음 옵션인 경우
     */
    static String[] normalize(String[] args) {
        List<String> result=new ArrayList<>();
        for(int i=0;i<args.length;i++) {
            String key=ALIASES.getOrDefault(args[i],args[i]);
            result.add(key);
            // 긴 옵션과 짧은 옵션을 혼합해도 값과 키의 경계가 유지된다.
            if(VALUE_OPTIONS.contains(key)) {
                if(i+1>=args.length||args[i+1].trim().isEmpty()||args[i+1].startsWith("-"))
                    throw new IllegalArgumentException("옵션 값 누락: "+key);
                result.add(args[++i]);
            }
        }
        return result.toArray(new String[0]);
    }

    /** 실제 지원 옵션과 독립 명령만 안내한다. 미지원 기능이나 출시 상태를 과장하지 않는다. */
    static void help(PrintWriter out) {
        out.println("Java Application Analyzer (JAA)");
        out.println();
        out.println("사용법: java -jar jaa.jar -s <프로젝트 경로> [옵션]");
        out.println("  미리보기: java -jar jaa.jar -s ./my-app -n");
        out.println("  분석:     java -jar jaa.jar -s ./my-app -o ./review -b http://localhost:8080");
        out.println();
        out.println("분석 옵션 (긴 이름과 짧은 이름은 동일):");
        out.println("  -s, --source <경로>       읽기 전용 분석 루트 (필수)");
        out.println("  -o, --output <경로>       새/빈 결과 폴더 (입력 루트 외부)");
        out.println("  -b, --base-url <주소>     테스트 주소 (기본: 미설정)");
        out.println("  -n, --dry-run             탐색 미리보기, 결과 생성 없음");
        out.println("  -f, --format <목록>       xlsx,json,postman,openapi,html");
        out.println("  -r, --report <목록>       api,db,flow,security,privacy,diagnostics,all (JSON/HTML 상세, 진단 항상 포함)");
        out.println("  -e, --encoding <문자셋>   분석 대상 파일: UTF-8, MS949, EUC-KR, AUTO");
        out.println("      --console-encoding <문자셋>  콘솔: AUTO(기본), UTF-8, MS949, EUC-KR (독립 명령에도 적용)");
        out.println("  -p, --profile <이름>      영문·숫자·점·밑줄·하이픈 1~80자, 첫 하이픈 제외, 기본 미설정 (이름만 기록)");
        out.println("  -c, --config <YAML>       명시 설정 파일");
        out.println("      --global-config <YAML> 전역 설정 파일");
        out.println("      --fail-on <위험도>    critical/high/medium/low (부분 분석 우선)");
        out.println();
        out.println("독립 명령:");
        out.println("  -h, --help                도움말");
        out.println("  -v, --version             버전");
        out.println("      --list-reports        보고서 목록");
        out.println("      --list-rules          적용 가능한 보안 규칙 목록 (사용자 규칙 포함: -s <경로> [-c <YAML>])");
        out.println("      --init-config -o <YAML> 새 설정 템플릿");
        out.println("      --verify-report <경로> 보고서 파일 해시 대조");
        out.println();
        out.println("종료 코드: 0 정상 완료, 2 입력 오류, 3 부분 분석/해시 불일치, 4 치명 오류, 5 정책 실패, 130 취소");
        out.println("지원 범위 미해결 시 PARTIAL(3)을 반환합니다. 대상 코드를 실행하거나 API를 호출하지 않습니다.");
    }
}
