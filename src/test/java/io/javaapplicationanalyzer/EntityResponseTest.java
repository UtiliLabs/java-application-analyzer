package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.file.*;
import java.util.*;

/** Spring ResponseEntity 본문과 상태·헤더·미해결 객체를 구분하는 정답 시험. */
public final class EntityResponseTest {
    private static int checks;
    /** 양성뿐 아니라 미해결/음성을 고정 정답으로 확인한다. */
    private static void check(boolean result,String label){if(!result)throw new AssertionError(label);checks++;}
    /** 합성 Java 소스는 파싱만 수행하고 절대로 실행하지 않는다. */
    public static void main(String[] args)throws Exception{
        Path root=Paths.get("src/test/fixtures/entity-response").toRealPath();
        JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
        Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
        check(result.failed==0&&rows.size()==51,"all routes");
        for(String name:Arrays.asList("ok","status","builder","constructor","encoded","branch","html","json","fq","mvc","local","localAlias","service","part")){
            Row row=rows.get("/entity/"+name);
            check(row.get("RES_PI").equals("Y"),name+" body PI");
            check(row.get("RESPONSE").contains("ResponseEntity 본문 원천 후보"),name+" body evidence");
        }
        Row boxed=rows.get("/entity/boxed");
        check(boxed.get("RES_CREDIT").equals("Y")&&boxed.get("REQ_CREDIT").equals("Y"),"primitive boxing and credit");
        check(boxed.get("ISSUES").contains("API_EXCESS_DATA"),"credit review issue");
        check(rows.get("/entity/encoded").get("RESPONSE").contains("ENCODED"),"encoding retained");
        check(rows.get("/entity/hashed").get("RES_PI").equals("U")&&rows.get("/entity/hashed").get("RESPONSE").contains("HASHED"),"hash unknown classification");
        check(rows.get("/entity/branch").get("CLASS_REASON").contains("TRUE"),"conditional body inclusion");
        check(rows.get("/entity/html").get("ISSUES").contains("XSS_HTML_RETURN"),"html wrapper review");
        check(!rows.get("/entity/json").get("ISSUES").contains("XSS_HTML_RETURN"),"JSON negative");
        check(rows.get("/entity/status").sourceStatuses.contains(202),"status evidence");
        for(String name:Arrays.asList("fixed","header","raw","wildcard","dynamic","shadow","fake","overwrite","mutable","statusShadow","partMissingMedia","partDuplicate")){
            Row row=rows.get("/entity/"+name);
            check(!row.get("RES_PI").equals("Y"),name+" not body positive");
            check(!row.get("RESPONSE").contains("ResponseEntity 본문 원천 후보"),name+" not fabricated");
        }
        check(rows.get("/entity/overwrite").get("DIAGNOSTICS").contains("ResponseEntity 본문 원천 미해결"),"overwritten body unresolved recorded");
        check(rows.get("/entity/getBody").get("RES_PI").equals("Y")&&rows.get("/entity/getBody").get("DATA_FLOW").contains("ResponseEntity.getBody"),"explicit scalar extraction");
        check(rows.get("/entity/shadow").sourceStatuses.isEmpty(),"shadowed factory not status");
        check(rows.get("/entity/statusShadow").sourceStatuses.isEmpty(),"shadowed status not constant");
        check(rows.get("/entity/dynamic").get("DIAGNOSTICS").contains("ResponseEntity 본문 원천 미해결"),"dynamic unresolved recorded");
        check(rows.get("/entity/partDuplicate").get("DIAGNOSTICS").contains("Multipart 원천 이름 충돌"),"duplicate part diagnostic");
        for(String name:Arrays.asList("ternaryBody","ternaryWrapper")){
            Row row=rows.get("/entity/"+name);
            check(row.get("RES_PI").equals("Y")&&row.get("CLASS_REASON").contains("TERNARY")&&row.get("CLASS_REASON").contains("TRUE"),name+" conditional body");
            check(!row.get("CLASS_REASON").contains("FALSE"),name+" fixed arm not classified");
        }
        Row conditionalCredit=rows.get("/entity/ternaryLocal");
        check(conditionalCredit.get("RES_CREDIT").equals("Y")&&conditionalCredit.get("RESPONSE").contains("ResponseEntity 본문 원천 후보"),"conditional boxed local body");
        check(!rows.get("/entity/ternaryFixed").get("RES_PI").equals("Y"),"unreachable body origin");
        Row serviceArg=rows.get("/entity/argService");
        check(serviceArg.get("RES_PI").equals("Y")&&serviceArg.get("CLASS_REASON").contains("TERNARY ARG")&&serviceArg.get("RESPONSE").contains("ResponseEntity 본문 원천 후보"),"conditional argument service wrapper");
        Row logArg=rows.get("/entity/argLog");
        check(logArg.items("OTHER_SINKS").size()==2&&logArg.get("LOG_PRIV").equals("Y")&&logArg.get("ISSUES").contains("PRIVACY_LOG"),"conditional log origins");
        check(!rows.get("/entity/argClear").get("RES_PI").equals("Y")&&rows.get("/entity/argClear").get("OTHER_SINKS").isEmpty(),"conditional overwrite cannot restore stale origin");
        check(rows.get("/entity/argComplex").get("OTHER_SINKS").isEmpty()
                &&!rows.get("/entity/argComplex").get("DIAGNOSTICS").contains("중첩 삼항식 원천 미해결"),
                "prefix assignment clears the origin before evaluating either conditional arm");
        check(rows.get("/entity/argMulti").items("OTHER_SINKS").size()==2&&rows.get("/entity/argMulti").items("OTHER_SINKS").stream().allMatch(v->v.contains("#1 TRUE")&&v.contains("#2 TRUE")),"correlated argument paths");
        check(rows.get("/entity/argNegated").items("OTHER_SINKS").size()==2&&rows.get("/entity/argNegated").items("OTHER_SINKS").stream().noneMatch(v->v.contains("#1 TRUE")&&v.contains("#2 TRUE")),"negated argument paths");
        check(rows.get("/entity/argIndependent").items("OTHER_SINKS").size()==4,"independent argument paths");
        Row multiService=rows.get("/entity/argMultiService");
        check(multiService.get("RES_PI").equals("Y")&&multiService.get("CLASS_REASON").contains("#1 FALSE")&&multiService.get("CLASS_REASON").contains("#2 TRUE"),"second service argument returned on feasible path");
        for(String name:Arrays.asList("nestedBody","nestedEncoded","calleeWrapper","calleeGetBody")){
            Row row=rows.get("/entity/"+name);
            check(row.get("RES_PI").equals("Y"),name+" conditional returned source");
            check(row.get("CLASS_REASON").contains("TRUE")&&!row.get("CLASS_REASON").contains("FALSE"),name+" only feasible branch");
        }
        check(rows.get("/entity/nestedBody").get("CLASS_REASON").contains("TERNARY NESTED"),"nested body condition evidence");
        check(rows.get("/entity/nestedEncoded").get("RESPONSE").contains("ENCODED"),"nested body protection retained");
        check(rows.get("/entity/calleeWrapper").get("RESPONSE").contains("ResponseEntity 본문 원천 후보")&&rows.get("/entity/calleeWrapper").get("CLASS_REASON").contains("CALL BOOL"),"conditional service wrapper");
        Row calleeCredit=rows.get("/entity/calleeCredit");
        check(calleeCredit.get("RES_CREDIT").equals("Y")&&calleeCredit.get("CLASS_REASON").contains("CALL BOOL")&&calleeCredit.get("CLASS_REASON").contains("TRUE"),"negated boolean credit return");
        for(String name:Arrays.asList("calleeFalse","contradictory","boxedCondition"))
            check(!rows.get("/entity/"+name).get("RES_PI").equals("Y"),name+" no invented body origin");
        check(rows.get("/entity/nestedContradiction").get("OTHER_SINKS").isEmpty(),"unreachable nested source");
        List<String> chosen=rows.get("/entity/calleeTwoOrigins").items("OTHER_SINKS");
        check(chosen.size()==2&&chosen.stream().anyMatch(v->v.contains("phoneNo")&&v.contains("TRUE"))&&chosen.stream().anyMatch(v->v.contains("email")&&v.contains("FALSE")),"conditional service return two actual origins");
        System.out.println("Entity response checks: "+checks+" passed");
    }
}
