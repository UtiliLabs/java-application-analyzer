package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.config.Settings;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 명시 HTML 반환·파일 경로/내용의 실제 정적 관계 및 정상/미해결 경계를 검증한다. */
public final class HtmlFileFlowTest {
    private static int checks;
    /** 정답이 다른 경우 즉시 실패하며 예상 결과를 자동 생성하지 않는다. */
    private static void check(boolean condition,String label){if(!condition)throw new AssertionError(label);checks++;}
    /** 해당 API에 연결된 개별 보안 규칙의 고유 건수를 확인한다. */
    private static long count(Row row,String rule){return row.items("ISSUES").stream().filter(x->x.contains(" / "+rule+" / ")).count();}
    /** 합성 입력을 실제 구문 분석기로 분석한다. 대상 코드는 실행하지 않는다. */
    public static void main(String[] args)throws Exception{
        Path root=Paths.get("src/test/fixtures/html-file").toRealPath();
        JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
        Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
        check(result.failed==0&&rows.size()==17,"17 API declarations");
        check(count(rows.get("/html"),"XSS_HTML_RETURN")==1,"class HTML and interprocedural concat");
        check(count(rows.get("/json"),"XSS_HTML_RETURN")==0,"JSON override");
        check(count(rows.get("/multi"),"XSS_HTML_RETURN")==0,"ambiguous media");
        check(count(rows.get("/constant"),"XSS_HTML_RETURN")==0,"fixed value");
        check(count(rows.get("/encoded"),"XSS_HTML_RETURN")==0,"transformed value");
        check(count(rows.get("/branch"),"XSS_HTML_RETURN")==1,"conditional path");
        check(rows.get("/branch").get("REASONS").contains("TRUE"),"condition evidence");
        check(count(rows.get("/overwrite"),"XSS_HTML_RETURN")==0,"overwritten value");
        check(count(rows.get("/view"),"XSS_HTML_RETURN")==0,"MVC view not HTML body");
        check(count(rows.get("/body"),"XSS_HTML_RETURN")==1,"explicit body");
        check(rows.get("/html").get("SUSPECT_YNU").equals("Y")&&!rows.get("/html").get("FINDING_YNU").equals("Y"),"candidate only");
        check(rows.get("/html").get("STANDARDS").contains("CWE-79")&&rows.get("/html").get("FIXES").contains("인코딩"),"standard and fix");
        check(!rows.get("/html").get("REASONS").contains("<p>"),"literal not exported by finding");
        check(count(rows.get("/write"),"PRIVACY_FILE")==1,"byte content");
        check(count(rows.get("/writeString"),"PRIVACY_FILE")==1,"string content");
        check(count(rows.get("/writeEncoded"),"PRIVACY_FILE")==1,"encoded content remains candidate");
        check(rows.get("/writeEncoded").get("REASONS").contains("ENCODED"),"encoding evidence");
        check(count(rows.get("/copy"),"PATH_INPUT")==1,"copy destination path");
        check(count(rows.get("/move"),"PATH_INPUT")==2,"move two paths");
        check(count(rows.get("/safe"),"PRIVACY_FILE")==0,"fixed content");
        check(count(rows.get("/pathOnly"),"PRIVACY_FILE")==0&&count(rows.get("/pathOnly"),"PATH_INPUT")==1,"path not file content");
        check(count(rows.get("/shadow"),"PRIVACY_FILE")==0,"shadow receiver");
        check(rows.get("/write").get("STANDARDS").contains("CWE-312"),"privacy file standard");
        // 규칙 비활성화는 개별 정책에서 독립적으로 적용되어야 한다.
        Path temp=Files.createTempDirectory("jaa-html-file-policy");
        try{
            Files.copy(root.resolve("Api.java"),temp.resolve("Api.java"));
            Path global=temp.resolve("global.yml");
            Files.write(global,"security:\n  disabledRules: [XSS_HTML_RETURN, PRIVACY_FILE]\n".getBytes(StandardCharsets.UTF_8));
            Settings settings=Settings.load(temp,Collections.singletonMap("--global-config",global.toString()));
            JavaSourceAnalyzer.Result disabled=new JavaSourceAnalyzer(settings).analyze(new SourceScanner().scan(temp,settings),null);
            Map<String,Row> filtered=new HashMap<>();for(Row row:disabled.rows)if(row.get("ROW_TYPE").equals("API"))filtered.put(row.get("PATH"),row);
            check(count(filtered.get("/html"),"XSS_HTML_RETURN")==0,"disabled HTML rule");
            check(count(filtered.get("/write"),"PRIVACY_FILE")==0,"disabled privacy file rule");
            check(count(filtered.get("/move"),"PATH_INPUT")==2,"independent path rule preserved");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(temp)){for(Path file:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(file);}}
        System.out.println("HTML/file flow checks: "+checks+" passed");
    }
}
