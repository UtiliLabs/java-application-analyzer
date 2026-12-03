package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.ImpactIndex;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.file.*;
import java.util.*;

/** 필터 체인의 순서·HTTP Method·모듈·조건부 활성과 미해결 매처의 정답을 검증한다. */
public final class SpringAccessTest {
    private static int checks;
    private static void check(boolean yes,String label){if(!yes)throw new AssertionError(label);checks++;}
    private static String key(Row r){String source=r.items("EVIDENCE").get(0);return source.substring(0,source.indexOf('/'))+":"+r.get("METHOD")+":"+r.get("PATH");}
    private static void decision(Row r,String value){check(r.get("ACCESS_DETAIL").contains("최초 인가 규칙 후보 / "+value),value+" declaration: "+key(r)+" / "+r.get("ACCESS_DETAIL"));}
    private static void unresolved(Row r,String reason){check(!r.get("ACCESS_DETAIL").contains("최초 인가 규칙 후보"),"no fabricated rule: "+key(r));check(r.get("ACCESS_DETAIL").contains(reason),reason+" diagnostic: "+key(r));}
    /** 합성 소스를 파싱만 하고 실제 Spring 또는 API 실행은 하지 않는다. */
    public static void main(String[] args)throws Exception{
        Path root=Paths.get("src/test/fixtures/access-chain").toRealPath();
        JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
        Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(key(row),row);
        check(result.failed==0&&rows.size()==18,"all APIs");
        decision(rows.get("main:GET:/api/public"),"permitAll");decision(rows.get("main:POST:/api/public"),"authenticated");decision(rows.get("main:GET:/api/admin"),"hasRole (ADMIN)");decision(rows.get("main:GET:/api/general/{id}"),"hasAuthority (READ)");
        decision(rows.get("main:GET:/health"),"permitAll");decision(rows.get("main:POST:/outside"),"denyAll");decision(rows.get("main:GET:/api/one"),"hasAuthority ([보호 처리])");
        check(rows.get("main:GET:/api/one").get("ACCESS_DETAIL").contains("jakarta.annotation.security.DenyAll 메서드 선언"),"method access declaration");
        unresolved(rows.get("main:GET:/api/item/{id}"),"선행 인가 매처 미해결");unresolved(rows.get("main:ANY:/api/public"),"선행 인가 매처 미해결");unresolved(rows.get("main:GET:/api/admin/"),"선행 인가 매처 미해결");
        unresolved(rows.get("conditional:GET:/same"),"선행 필터 체인");unresolved(rows.get("ambiguous:GET:/same"),"복수 필터 체인 순서");unresolved(rows.get("unknown:GET:/same"),"선행 필터 체인");unresolved(rows.get("scoped:GET:/same"),"일치 후보 없음");unresolved(rows.get("shadow:GET:/same"),"선행 필터 체인");
        decision(rows.get("isolated:GET:/same"),"authenticated");
        unresolved(rows.get("main:GET:/ignored/path"),"필터 제외 선언 후보");unresolved(rows.get("ignoreunknown:GET:/same"),"필터 제외 설정 조건·매처 미해결");
        check(rows.get("main:GET:/ignored/path").relatedAccess.size()==1,"ignoring relation");
        check(rows.get("main:GET:/api/public").relatedAccess.size()==1,"chain relation");
        check(rows.get("main:GET:/api/public").relatedAccess.keySet().equals(rows.get("main:POST:/api/public").relatedAccess.keySet()),"shared chain identity");
        check(!rows.get("main:GET:/api/public").relatedAccess.keySet().equals(rows.get("main:GET:/health").relatedAccess.keySet()),"fallback chain separate");
        ImpactIndex.Result impact=ImpactIndex.build(result.rows);
        check(impact.relations.stream().anyMatch(edge->edge.get("kind").equals("SECURITY_CONFIG")&&edge.get("from").equals(rows.get("main:GET:/ignored/path").get("API_ID"))),"ignore reverse relation source");
        check(impact.reverse.stream().anyMatch(item->item.get("kind").equals("SECURITY_CONFIG")&&((Collection<?>)item.get("apiIds")).contains(rows.get("main:GET:/api/public").get("API_ID"))),"config reverse relation");
        for(Row row:rows.values())check(row.get("AUTHN").equals("U")&&row.get("AUTHZ").equals("U"),"runtime access not asserted: "+key(row));
        Row post=rows.get("main:POST:/api/public"),any=rows.get("main:ANY:/api/public");
        check(post.get("ISSUES").contains("API_CSRF_DISABLED"),"write method CSRF candidate");check(any.get("ISSUES").contains("API_CSRF_DISABLED"),"ANY CSRF candidate");
        check(!rows.get("main:GET:/api/public").get("ISSUES").contains("API_CSRF_DISABLED"),"GET no write candidate");check(!rows.get("main:POST:/outside").get("ISSUES").contains("API_CSRF_DISABLED"),"fallback chain not linked to unrelated CSRF");
        check(post.issueRecords.keySet().equals(any.issueRecords.keySet()),"shared finding identity");
        check(result.rows.stream().filter(r->r.get("ENTRY_ID").startsWith("ACCESS-")).count()==14,"standalone chain declarations retained");
        for(Row row:result.rows)check(!row.cells.toString().contains("SECRET_TEST_VALUE_SHOULD_NOT_LEAK"),"no role literal leakage");
        // 실제 설정으로 규칙을 비활성화하여 선언 분석과 이슈 탐지를 분리한다.
        Path config=Files.createTempFile("jaa-access-policy-",".yml");try{
            Files.write(config,Arrays.asList("security:","  disabledRules: [API_CSRF_DISABLED]"),java.nio.charset.StandardCharsets.UTF_8);
            Settings policy=Settings.load(root,Collections.singletonMap("--config",config.toString()));
            JavaSourceAnalyzer.Result disabled=new JavaSourceAnalyzer(policy).analyze(new SourceScanner().scan(root,policy),null);
            check(disabled.rows.stream().noneMatch(row->row.get("ISSUES").contains("API_CSRF_DISABLED")),"policy disabled CSRF candidate");
            check(disabled.rows.stream().anyMatch(row->row.get("ROW_TYPE").equals("API")&&row.get("ACCESS_DETAIL").contains("CSRF 비활성 선언")),"declaration retained despite disabled rule");
        }finally{Files.deleteIfExists(config);}
        System.out.println("Spring access checks: "+checks+" passed");
    }
}
