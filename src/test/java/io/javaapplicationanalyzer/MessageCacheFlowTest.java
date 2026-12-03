package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.config.Settings;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 메시지 본문과 캐시 값의 실제 요청 원천 및 메타데이터 구분을 검증한다. */
public final class MessageCacheFlowTest {
    private static int checks;
    /** 고정 정답과 다르면 즉시 실패한다. */
    private static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);checks++;}
    /** 해당 규칙의 개별 이슈 건수를 반환한다. */
    private static long count(Row row,String rule){return row.items("ISSUES").stream().filter(x->x.contains(" / "+rule+" / ")).count();}
    /** 실제 파서와 설정 정책을 실행한다. 합성 서비스는 실행하지 않는다. */
    public static void main(String[] args)throws Exception{
        Path root=Paths.get("src/test/fixtures/message-cache").toRealPath();
        JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
        Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
        check(result.failed==0&&rows.size()==18,"18 API declarations");
        for(String path:Arrays.asList("/kafka","/default","/jms","/rabbit","/encoded")){
            check(count(rows.get(path),"PRIVACY_MESSAGE")==1,path+" payload finding");
            check(rows.get(path).get("OTHER_SINKS").contains("메시지 본문 후보"),path+" payload role");
        }
        for(String path:Arrays.asList("/cache","/redis","/branch")){
            check(count(rows.get(path),"PRIVACY_CACHE")==1,path+" cache finding");
            check(rows.get(path).get("OTHER_SINKS").contains("캐시 값 후보"),path+" value role");
        }
        for(String path:Arrays.asList("/kafkaKey","/kafkaTopic","/cacheKey","/cacheRead","/shadow","/fixed","/unknown","/overload")){
            check(count(rows.get(path),"PRIVACY_MESSAGE")==0&&count(rows.get(path),"PRIVACY_CACHE")==0,path+" negative");
        }
        check(count(rows.get("/credit"),"PRIVACY_MESSAGE")==1,"credit score payload");
        check(count(rows.get("/same"),"PRIVACY_MESSAGE")==1,"same source as key and value not double counted");
        check(rows.get("/same").get("OTHER_SINKS").contains("메시지 키 후보")&&rows.get("/same").get("OTHER_SINKS").contains("메시지 본문 후보"),"separate roles for same source");
        check(rows.get("/kafkaKey").get("OTHER_SINKS").contains("메시지 키 후보"),"key role");
        check(rows.get("/kafkaTopic").get("OTHER_SINKS").contains("메시지 토픽 후보"),"topic role");
        check(rows.get("/cacheRead").get("OTHER_SINKS").contains("캐시 키 후보"),"read key role");
        check(rows.get("/encoded").get("REASONS").contains("ENCODED"),"encoded state");
        check(rows.get("/branch").get("REASONS").contains("TRUE"),"branch evidence");
        check(rows.get("/cache").get("SUSPECT_YNU").equals("Y")&&!rows.get("/cache").get("FINDING_YNU").equals("Y"),"not confirmed");
        check(rows.get("/kafka").get("STANDARDS").contains("CWE-201"),"message standard");
        check(rows.get("/cache").get("CHECKS").contains("TTL"),"cache verification");
        Path temp=Files.createTempDirectory("jaa-message-cache-policy");
        try{
            Files.copy(root.resolve("Api.java"),temp.resolve("Api.java"));Path global=temp.resolve("global.yml");
            Files.write(global,"security:\n  disabledRules: [PRIVACY_MESSAGE]\n".getBytes(StandardCharsets.UTF_8));
            Settings settings=Settings.load(temp,Collections.singletonMap("--global-config",global.toString()));
            JavaSourceAnalyzer.Result disabled=new JavaSourceAnalyzer(settings).analyze(new SourceScanner().scan(temp,settings),null);
            Map<String,Row> filtered=new HashMap<>();for(Row row:disabled.rows)if(row.get("ROW_TYPE").equals("API"))filtered.put(row.get("PATH"),row);
            check(count(filtered.get("/kafka"),"PRIVACY_MESSAGE")==0,"disabled message rule");
            check(filtered.get("/kafka").get("OTHER_SINKS").contains("메시지 본문 후보"),"role retained");
            check(count(filtered.get("/cache"),"PRIVACY_CACHE")==1,"independent cache rule");
        }finally{try(java.util.stream.Stream<Path> files=Files.walk(temp)){for(Path f:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(f);}}
        System.out.println("Message/cache flow checks: "+checks+" passed");
    }
}
