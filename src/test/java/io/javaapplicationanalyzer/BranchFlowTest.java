package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.config.Settings;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 조건별 원천, 보호 상태와 합류 경계의 정답·음성 검사. 대상 코드를 실행하지 않는다. */
public final class BranchFlowTest {
    private static int checks;
    private static void check(boolean condition,String label){if(!condition)throw new AssertionError(label);checks++;}
    /** 합성 선언만 파싱하여 각 API의 원천과 조건을 대조한다. */
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-branch").toRealPath();
        try{
            String code="package demo; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; import java.util.Base64; "
                +"@RestController class Api {Logger logger; Work work; "
                +"@GetMapping(\"/split\") void split(@RequestParam String phone,@RequestParam boolean flag){String x=phone; if(flag){x=\"fixed\";} logger.info(x);} "
                +"@GetMapping(\"/constant\") void constant(@RequestParam String phone){if(false){logger.info(phone);}} "
                +"@GetMapping(\"/early\") void early(@RequestParam String phone,@RequestParam boolean flag){if(flag)return;logger.info(phone);} "
                +"@GetMapping(\"/same\") void same(@RequestParam String phone,@RequestParam boolean flag){String x=work.same(phone,flag);logger.info(x);} "
                +"@GetMapping(\"/different\") void different(@RequestParam String phone,@RequestParam boolean flag){String x=work.different(phone,flag);logger.info(x);} "
                +"@GetMapping(\"/transform\") void transform(@RequestParam String phone,@RequestParam boolean flag){String x=phone;if(flag){byte[] b=phone.getBytes();x=Base64.getEncoder().encodeToString(b);}logger.info(x);} "
                +"@GetMapping(\"/scope\") void scope(@RequestParam String phone,@RequestParam boolean flag){if(flag){String x=phone;logger.info(x);}logger.info(\"fixed\");} "
                +"@GetMapping(\"/effect\") void effect(@RequestParam String phone){if(work.test()){logger.info(phone);}} "
                +"@GetMapping(\"/nested\") void nested(@RequestParam String phone,@RequestParam boolean a,@RequestParam boolean b){if(a){if(b){logger.info(phone);}}} "
                +"@GetMapping(\"/nestedCall\") void nestedCall(@RequestParam String phone){logger.info(work.identity(phone));} "
                +"@GetMapping(\"/nestedEncode\") void nestedEncode(@RequestParam String phone){logger.info(Base64.getEncoder().encodeToString(phone.getBytes()));} "
                +"@GetMapping(\"/overwrite\") void overwrite(@RequestParam String phone){logger.info(phone=\"fixed\",phone);logger.info(phone);} "
                +"@GetMapping(\"/ordered\") void ordered(@RequestParam String phone){logger.info(phone,phone=\"fixed\");} "
                +"@GetMapping(\"/afterComplex\") void afterComplex(@RequestParam String phone){work.noop(1+1);logger.info(phone);} "
                +"@GetMapping(\"/once\") void once(@RequestParam String phone){logger.info(phone);} "
                +"@GetMapping(\"/credit\") int credit(@RequestParam(\"credit_score\") int score){return work.score(score);} "
                +"@GetMapping(\"/creditBranch\") int creditBranch(@RequestParam int creditScore,@RequestParam boolean flag){if(flag)return creditScore;return 0;} "
                +"@GetMapping(\"/creditEncoded\") String creditEncoded(@RequestParam String creditScore){return Base64.getEncoder().encodeToString(creditScore.getBytes());} "
                +"@GetMapping(\"/creditHashed\") byte[] creditHashed(@RequestParam String creditScore){java.security.MessageDigest digest=null;return digest.digest(creditScore.getBytes());} "
                +"@GetMapping(\"/ternaryInit\") void ternaryInit(@RequestParam String phone,@RequestParam boolean flag){String x=flag?phone:\"fixed\";logger.info(x);} "
                +"@GetMapping(\"/ternaryAssign\") void ternaryAssign(@RequestParam String phone,@RequestParam boolean flag){String x=phone;x=flag?\"fixed\":phone;logger.info(x);} "
                +"@GetMapping(\"/ternaryReturn\") int ternaryReturn(@RequestParam int creditScore,@RequestParam boolean flag){return flag?creditScore:0;} "
                +"@GetMapping(\"/ternaryConstant\") void ternaryConstant(@RequestParam String phone){String x=false?phone:\"fixed\";logger.info(x);} "
                +"@GetMapping(\"/ternaryNested\") void ternaryNested(@RequestParam String phone,@RequestParam boolean a,@RequestParam boolean b){String x=a?(b?phone:\"fixed\"):\"fixed\";logger.info(x);} "
                +"@GetMapping(\"/ternaryService\") void ternaryService(@RequestParam String phone,@RequestParam boolean flag){String x=work.ternarySame(phone,flag);logger.info(x);} "
                +"@GetMapping(\"/ternaryMixed\") void ternaryMixed(@RequestParam String phone,@RequestParam boolean flag){String x=work.ternaryDifferent(phone,flag);logger.info(x);} "
                +"@GetMapping(\"/ternaryEffect\") void ternaryEffect(@RequestParam String phone){String x=work.test()?phone:\"fixed\";logger.info(x);} "
                +"@GetMapping(\"/ternaryEncoding\") void ternaryEncoding(@RequestParam String phone,@RequestParam boolean flag){String x=flag?Base64.getEncoder().encodeToString(phone.getBytes()):phone;logger.info(x);} "
                +"@GetMapping(\"/ternaryNegation\") void ternaryNegation(@RequestParam String phone){String x=!true?phone:\"fixed\";logger.info(x);} "
                +"@GetMapping(\"/ternaryShortCircuit\") void ternaryShortCircuit(@RequestParam String phone,@RequestParam boolean flag){String x=(false&&flag)?phone:\"fixed\";logger.info(x);} "
                +"@GetMapping(\"/ternaryOverwrite\") String ternaryOverwrite(@RequestParam String phone,@RequestParam boolean flag){String x=flag?(phone=\"fixed\"):(phone=\"other\");return phone;} "
                +"@GetMapping(\"/assignOverwrite\") String assignOverwrite(@RequestParam String phone,@RequestParam boolean flag){String x=phone;x=flag?(phone=\"fixed\"):(phone=\"other\");return phone;} "
                +"@GetMapping(\"/ternaryBoth\") void ternaryBoth(@RequestParam String phone,@RequestParam String email,@RequestParam boolean flag){String x=flag?phone:email;logger.info(x);} "
                +"@GetMapping(\"/ternaryArgConstant\") void ternaryArgConstant(@RequestParam String phone){logger.info(true?phone:\"fixed\");} "
                +"@GetMapping(\"/ternaryArgFalse\") void ternaryArgFalse(@RequestParam String phone){logger.info(false?phone:\"fixed\");} "
                +"@GetMapping(\"/ternaryArgDynamic\") void ternaryArgDynamic(@RequestParam String phone,@RequestParam boolean flag){logger.info(flag?phone:\"fixed\");} "
                +"@GetMapping(\"/argBoth\") void argBoth(@RequestParam String phone,@RequestParam String email,@RequestParam boolean flag){logger.info(flag?phone:email);} "
                +"@GetMapping(\"/argPrefix\") void argPrefix(@RequestParam String phone,@RequestParam boolean flag){logger.info(\"{}\",flag?phone:\"fixed\");} "
                +"@GetMapping(\"/argOverwrite\") void argOverwrite(@RequestParam String phone,@RequestParam boolean flag){logger.info(phone=\"fixed\",flag?phone:\"other\");logger.info(phone);} "
                +"@GetMapping(\"/argArmOverwrite\") String argArmOverwrite(@RequestParam String phone,@RequestParam boolean flag){logger.info(flag?(phone=\"fixed\"):(phone=\"other\"));return phone;} "
                +"@GetMapping(\"/argMultiple\") void argMultiple(@RequestParam String phone,@RequestParam String email,@RequestParam boolean flag){logger.info(flag?phone:\"fixed\",flag?email:\"other\");} "
                +"@GetMapping(\"/argNegated\") void argNegated(@RequestParam String phone,@RequestParam String email,@RequestParam boolean flag){logger.info(flag?phone:\"fixed\",!flag?email:\"other\");} "
                +"@GetMapping(\"/argIndependent\") void argIndependent(@RequestParam String phone,@RequestParam String email,@RequestParam boolean a,@RequestParam boolean b){logger.info(a?phone:\"fixed\",b?email:\"other\");} "
                +"@GetMapping(\"/argUnsafePrefix\") void argUnsafePrefix(@RequestParam String phone,@RequestParam String email,@RequestParam boolean flag){logger.info(flag?(phone=\"fixed\"):phone,flag?email:\"other\");} "
                +"@GetMapping(\"/argLastEffect\") String argLastEffect(@RequestParam String phone,@RequestParam boolean flag){logger.info(flag?phone:\"fixed\",flag?(phone=\"fixed\"):(phone=\"other\"));return phone;} "
                +"@GetMapping(\"/argFixedPrefix\") void argFixedPrefix(@RequestParam String phone,@RequestParam boolean flag){logger.info(false?phone:\"fixed\",flag?phone:\"other\");} "
                +"@GetMapping(\"/argBoxed\") void argBoxed(@RequestParam String phone,@RequestParam String email,@RequestParam Boolean flag){logger.info(flag?phone:\"fixed\",flag?email:\"other\");} "
                +"@GetMapping(\"/argBoxedCatch\") String argBoxedCatch(@RequestParam String phone){Boolean flag=null;try{return flag?phone:\"fixed\";}catch(NullPointerException e){return phone;}} "
                +"@GetMapping(\"/argImpure\") void argImpure(@RequestParam String phone){logger.info(work.test()?phone:\"fixed\");} "
                +"@GetMapping(\"/argEncoded\") void argEncoded(@RequestParam String phone,@RequestParam boolean flag){logger.info(flag?Base64.getEncoder().encodeToString(phone.getBytes()):phone);} "
                +"@GetMapping(\"/argReturn\") int argReturn(@RequestParam int creditScore,@RequestParam boolean flag){return work.score(flag?creditScore:0);} "
                +"@GetMapping(\"/argInitializer\") String argInitializer(@RequestParam String phone,@RequestParam boolean flag){String x=work.identity(flag?phone:\"fixed\");return x;} "
                +"@GetMapping(\"/argSuffix\") void argSuffix(@RequestParam String phone,@RequestParam boolean flag){logger.info(flag?phone:\"fixed\",phone=\"other\");logger.info(phone);} "
                +"@GetMapping(\"/correlatedIf\") void correlatedIf(@RequestParam String phone,@RequestParam boolean flag){if(flag){if(!flag)logger.info(phone);} } "
                +"@GetMapping(\"/correlatedStatements\") void correlatedStatements(@RequestParam String phone,@RequestParam boolean flag){String x=flag?phone:\"fixed\";if(!flag)logger.info(x);} "
                +"@GetMapping(\"/correlatedArg\") void correlatedArg(@RequestParam String phone,@RequestParam boolean flag){if(flag)logger.info(!flag?phone:\"fixed\");} "
                +"@GetMapping(\"/argThenIf\") void argThenIf(@RequestParam String phone,@RequestParam boolean flag){logger.info(flag?\"a\":\"b\");if(flag)logger.info(phone);} "
                +"@GetMapping(\"/nestedDynamic\") void nestedDynamic(@RequestParam String phone,@RequestParam boolean flag){logger.info(work.identity(flag?phone:\"fixed\"));} "
                +"@GetMapping(\"/nestedEncodedDynamic\") void nestedEncodedDynamic(@RequestParam String phone,@RequestParam boolean flag){logger.info(Base64.getEncoder().encodeToString(work.identity(flag?phone:\"fixed\").getBytes()));} "
                +"@GetMapping(\"/nestedBoth\") void nestedBoth(@RequestParam String phone,@RequestParam String email,@RequestParam boolean a,@RequestParam boolean b){logger.info(work.identity(a?phone:\"fixed\"),work.identity(b?email:\"other\"));} "
                +"@GetMapping(\"/nestedContradiction\") void nestedContradiction(@RequestParam String phone,@RequestParam boolean flag){logger.info(work.identity(flag?(!flag?phone:\"fixed\"):\"other\"));} "
                +"@GetMapping(\"/calleeLiteralFalse\") String calleeLiteralFalse(@RequestParam String phone){return work.different(phone,false);} "
                +"@GetMapping(\"/calleeLiteralTrue\") String calleeLiteralTrue(@RequestParam String phone){return work.different(phone,true);} "
                +"@GetMapping(\"/calleeNegated\") String calleeNegated(@RequestParam String phone,@RequestParam boolean flag){return work.different(phone,!flag);} "
                +"@GetMapping(\"/calleeNested\") void calleeNested(@RequestParam String phone,@RequestParam boolean flag){logger.info(work.different(phone,flag));} "
                +"@GetMapping(\"/calleePriorCondition\") void calleePriorCondition(@RequestParam String phone,@RequestParam boolean flag){if(flag)logger.info(work.different(phone,!flag));} "
                +"@GetMapping(\"/calleeForward\") String calleeForward(@RequestParam String phone,@RequestParam boolean flag){if(flag)return work.forward(phone,flag);return \"fixed\";} "
                +"@GetMapping(\"/calleeSelectedBool\") String calleeSelectedBool(@RequestParam String phone,@RequestParam boolean flag){return work.different(phone,flag?false:true);} "
                +"@GetMapping(\"/calleeBoxed\") String calleeBoxed(@RequestParam String phone,@RequestParam Boolean flag){return work.different(phone,flag);} "
                +"@GetMapping(\"/calleeMutated\") String calleeMutated(@RequestParam String phone,@RequestParam boolean flag){return work.mutated(phone,flag);} "
                +"@GetMapping(\"/callerMutated\") String callerMutated(@RequestParam String phone,@RequestParam boolean flag){flag=false;return work.different(phone,flag);} "
                +"@GetMapping(\"/unsafeNested\") void unsafeNested(@RequestParam String phone,@RequestParam boolean flag){logger.info(work.identity(phone=\"fixed\"),work.identity(flag?phone:\"other\"));} "
                +"@GetMapping(\"/calleeScope\") String calleeScope(@RequestParam String phone,@RequestParam boolean flag){if(flag){String x=work.reverse(phone,!flag);if(flag)return x;}return \"fixed\";} "
                +"@GetMapping(\"/calleeTwoOrigins\") void calleeTwoOrigins(@RequestParam String phone,@RequestParam String email,@RequestParam boolean flag){logger.info(work.choose(phone,email,flag));} "
                +"@GetMapping(\"/recursive\") String recursive(@RequestParam String phone){return work.recursive(phone);} "
                +"@GetMapping(\"/boundedRecursion\") String boundedRecursion(@RequestParam String phone){return Work.down(3,phone);} "
                +"@GetMapping(\"/slotOverwrite\") void slotOverwrite(@RequestParam String phone){Slot slot=new Slot(); slot.value=phone; Slot alias=slot; alias.value=\"fixed\"; String[] array={phone}; String[] same=array; same[0]=\"fixed\"; logger.info(slot.value); logger.info(array[0]);} "
                +"@GetMapping(\"/constructorLimit\") void constructorLimit(@RequestParam String phone){java.io.FileOutputStream stream=new java.io.FileOutputStream(phone,false);} "
                +"@GetMapping(\"/ambiguousBinding\") String ambiguousBinding(@RequestParam(\"creditScore\") @RequestHeader(\"X-Score\") String value){return value;} } "
                +"@org.springframework.stereotype.Controller class View { @GetMapping(\"/view\") String view(@RequestParam String phone){return phone;} @ResponseBody @GetMapping(\"/body\") String body(@RequestParam String phone){return phone;} } "
                +"class Work{int score(int value){return value;} void noop(int value){} String identity(String v){return v;} String same(String v,boolean f){if(f)return v;else return v;} String different(String v,boolean f){if(f)return v;else return \"fixed\";} String ternarySame(String v,boolean f){return f?v:v;} String ternaryDifferent(String v,boolean f){return f?v:\"fixed\";} String forward(String v,boolean f){return different(v,f);} String mutated(String v,boolean f){f=!f;return f?v:\"fixed\";} String reverse(String v,boolean flag){return !flag?v:\"fixed\";} String choose(String a,String b,boolean f){return f?a:b;} String recursive(String v){return recursive(v);} static String down(int n,String v){if(n==0)return v;return down(n-1,v);} boolean test(){return true;}} final class Slot{String value;}";
            Files.write(root.resolve("Api.java"),code.getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);
            Map<String,Row> rows=new HashMap<>();for(Row r:result.rows)if(r.get("ROW_TYPE").equals("API"))rows.put(r.get("PATH"),r);
            check(result.failed==0&&rows.size()==81,"routes");
            check(rows.get("/split").get("OTHER_SINKS").contains("FALSE"),"false branch preserves original");
            check(!rows.get("/split").get("OTHER_SINKS").contains("TRUE"),"overwritten origin removed");
            check(rows.get("/split").get("ISSUES").contains("PRIVACY_LOG"),"conditional exposure");
            check(rows.get("/constant").get("OTHER_SINKS").isEmpty(),"unreachable false body not traced");
            check(rows.get("/early").get("OTHER_SINKS").contains("FALSE")&&!rows.get("/early").get("OTHER_SINKS").contains("TRUE"),"early return terminates path");
            check(rows.get("/same").get("ISSUES").contains("PRIVACY_LOG"),"equal branch return propagated");
            check(rows.get("/different").items("OTHER_SINKS").size()==1&&rows.get("/different").get("OTHER_SINKS").contains("CALL BOOL")&&rows.get("/different").get("OTHER_SINKS").contains("TRUE")&&!rows.get("/different").get("OTHER_SINKS").contains("FALSE"),"conditional return only feasible true path");
            check(rows.get("/transform").get("OTHER_SINKS").contains("ENCODED")&&rows.get("/transform").get("OTHER_SINKS").contains("TRUE"),"encoded branch");
            check(rows.get("/transform").get("OTHER_SINKS").contains("ORIGINAL")&&rows.get("/transform").get("OTHER_SINKS").contains("FALSE"),"original branch separate");
            check(rows.get("/transform").get("DATA_FLOW").contains("Base64")&&!rows.get("/transform").get("TRANSFORMS").contains("ENCRYPTED"),"encoding not encryption");
            check(rows.get("/scope").items("OTHER_SINKS").size()==1,"local scope and fixed input");
            check(rows.get("/effect").get("OTHER_SINKS").isEmpty()&&rows.get("/effect").get("DIAGNOSTICS").contains("부작용 가능 조건식"),"unknown condition conservative");
            check(rows.get("/nested").get("OTHER_SINKS").contains("TRUE / IF"),"nested path recorded");
            check(!rows.get("/split").get("DATA_FLOW").contains("fixed"),"literal not exported");
            check(rows.get("/nestedCall").get("OTHER_SINKS").contains("phone")&&rows.get("/nestedCall").get("ISSUES").contains("PRIVACY_LOG"),"nested return origin");
            check(rows.get("/nestedEncode").get("OTHER_SINKS").contains("ENCODED"),"nested encoding");
            check(rows.get("/overwrite").get("OTHER_SINKS").isEmpty(),"assignment before argument clears origin");
            check(rows.get("/ordered").get("ISSUES").contains("PRIVACY_LOG"),"left to right argument evaluation");
            check(rows.get("/afterComplex").get("ISSUES").contains("PRIVACY_LOG"),"known original after unrelated complex argument");
            check(rows.get("/once").items("OTHER_SINKS").size()==1&&rows.get("/once").items("ISSUES").size()==1,"single canonical sink and issue");
            check(rows.get("/credit").get("RES_CREDIT").equals("Y")&&rows.get("/credit").get("REQ_CREDIT").equals("Y")&&rows.get("/credit").get("ISSUES").contains("API_EXCESS_DATA"),"credit score actual return origin");
            check(rows.get("/creditBranch").get("RES_CREDIT").equals("Y")&&rows.get("/creditBranch").get("CLASS_REASON").contains("TRUE"),"conditional response inclusion");
            check(rows.get("/creditEncoded").get("RES_CREDIT").equals("Y")&&rows.get("/creditEncoded").get("RESPONSE").contains("ENCODED"),"reversible encoding retains classification");
            check(rows.get("/creditHashed").get("RES_CREDIT").equals("U")&&rows.get("/creditHashed").get("RESPONSE").contains("HASHED"),"hash legal identity unknown");
            check(rows.get("/ambiguousBinding").get("RES_CREDIT").equals("U"),"ambiguous request origin not asserted");
            check(rows.get("/view").get("RES_PI").equals("U")&&rows.get("/body").get("RES_PI").equals("Y"),"view versus explicit response body");
            // 직접 삼항식의 서로 다른 원천 및 보호 상태는 실행 후보별로 유지한다.
            check(rows.get("/ternaryInit").get("OTHER_SINKS").contains("TERNARY")&&rows.get("/ternaryInit").get("OTHER_SINKS").contains("TRUE")&&!rows.get("/ternaryInit").get("OTHER_SINKS").contains("FALSE"),"ternary initializer true only");
            check(rows.get("/ternaryAssign").get("OTHER_SINKS").contains("FALSE")&&!rows.get("/ternaryAssign").get("OTHER_SINKS").contains("TRUE"),"ternary assignment clears fixed origin");
            check(rows.get("/ternaryReturn").get("RES_CREDIT").equals("Y")&&rows.get("/ternaryReturn").get("CLASS_REASON").contains("TERNARY"),"ternary direct response");
            check(rows.get("/ternaryConstant").get("OTHER_SINKS").isEmpty(),"unreachable ternary arm");
            check(rows.get("/ternaryNested").get("OTHER_SINKS").contains("TRUE / TERNARY")&&rows.get("/ternaryNested").items("OTHER_SINKS").size()==1,"nested ternary path");
            check(rows.get("/ternaryService").get("ISSUES").contains("PRIVACY_LOG"),"same service ternary origin propagated");
            check(rows.get("/ternaryMixed").items("OTHER_SINKS").size()==1&&rows.get("/ternaryMixed").get("OTHER_SINKS").contains("CALL BOOL")&&rows.get("/ternaryMixed").get("OTHER_SINKS").contains("TRUE")&&!rows.get("/ternaryMixed").get("OTHER_SINKS").contains("FALSE"),"different service ternary separated");
            check(rows.get("/ternaryEffect").get("OTHER_SINKS").isEmpty()&&rows.get("/ternaryEffect").get("DIAGNOSTICS").contains("부작용 가능 삼항"),"impure ternary condition");
            check(rows.get("/ternaryEncoding").get("OTHER_SINKS").contains("ENCODED")&&rows.get("/ternaryEncoding").get("OTHER_SINKS").contains("ORIGINAL")&&rows.get("/ternaryEncoding").items("OTHER_SINKS").size()==2,"ternary protection separation");
            check(rows.get("/ternaryNegation").get("OTHER_SINKS").isEmpty(),"literal negation unreachable");
            check(rows.get("/ternaryShortCircuit").get("OTHER_SINKS").isEmpty(),"literal short circuit unreachable");
            check(!rows.get("/ternaryOverwrite").get("DATA_FLOW").contains("반환식")&&!rows.get("/ternaryOverwrite").get("RES_PI").equals("Y"),"legacy initializer cannot retain overwritten origin");
            check(!rows.get("/assignOverwrite").get("DATA_FLOW").contains("반환식")&&!rows.get("/assignOverwrite").get("RES_PI").equals("Y"),"legacy assignment cannot retain overwritten origin");
            check(rows.get("/ternaryBoth").items("OTHER_SINKS").size()==2&&rows.get("/ternaryBoth").items("OTHER_SINKS").stream().anyMatch(v->v.contains("phone")&&v.contains("TRUE"))&&rows.get("/ternaryBoth").items("OTHER_SINKS").stream().anyMatch(v->v.contains("email")&&v.contains("FALSE")),"two personal sources separated");
            check(rows.get("/ternaryArgConstant").get("ISSUES").contains("PRIVACY_LOG"),"constant nested argument");
            check(rows.get("/ternaryArgFalse").get("OTHER_SINKS").isEmpty(),"unreachable nested argument");
            check(rows.get("/ternaryArgDynamic").items("OTHER_SINKS").size()==1&&rows.get("/ternaryArgDynamic").get("OTHER_SINKS").contains("TERNARY ARG")&&rows.get("/ternaryArgDynamic").get("OTHER_SINKS").contains("TRUE"),"direct dynamic argument traced");
            check(rows.get("/argBoth").items("OTHER_SINKS").size()==2&&rows.get("/argBoth").items("OTHER_SINKS").stream().anyMatch(v->v.contains("phone")&&v.contains("TRUE"))&&rows.get("/argBoth").items("OTHER_SINKS").stream().anyMatch(v->v.contains("email")&&v.contains("FALSE")),"two conditional arguments origins separated");
            check(rows.get("/argPrefix").items("OTHER_SINKS").size()==1&&rows.get("/argPrefix").get("OTHER_SINKS").contains("TRUE"),"pure prefix argument supported");
            check(rows.get("/argOverwrite").get("OTHER_SINKS").isEmpty()
                    &&!rows.get("/argOverwrite").get("DIAGNOSTICS").contains("중첩 삼항식 원천 미해결"),
                    "first argument assignment is applied before either conditional arm");
            check(!rows.get("/argArmOverwrite").get("RES_PI").equals("Y")&&rows.get("/argArmOverwrite").get("OTHER_SINKS").isEmpty(),"conditional assignments clear origin in both branches");
            // 기존 미지원 경계 시험을 지원된 두 조건의 정확한 경로 시험으로 승격한다.
            List<String> multiple=rows.get("/argMultiple").items("OTHER_SINKS");
            check(multiple.size()==2,"same boolean: only two actual sources");
            check(multiple.stream().allMatch(v->v.contains("#1 TRUE")&&v.contains("#2 TRUE")&&!v.contains("FALSE")),"same condition no contradictory combinations");
            check(multiple.stream().anyMatch(v->v.contains("phone")&&v.contains("로그 인자 #1"))&&multiple.stream().anyMatch(v->v.contains("email")&&v.contains("로그 인자 #2")),"actual argument roles");
            List<String> negated=rows.get("/argNegated").items("OTHER_SINKS");
            check(negated.size()==2,"negated condition two actual sources");
            check(negated.stream().anyMatch(v->v.contains("phone")&&v.contains("#1 TRUE")&&v.contains("#2 FALSE")),"negation true path");
            check(negated.stream().anyMatch(v->v.contains("email")&&v.contains("#1 FALSE")&&v.contains("#2 TRUE")),"negation false path");
            List<String> independent=rows.get("/argIndependent").items("OTHER_SINKS");
            check(independent.size()==4,"independent parameters four source path records");
            check(independent.stream().filter(v->v.contains("phone")).count()==2&&independent.stream().filter(v->v.contains("email")).count()==2,"independent path multiplicity");
            check(independent.stream().anyMatch(v->v.contains("phone")&&v.contains("#2 FALSE"))&&independent.stream().anyMatch(v->v.contains("email")&&v.contains("#1 FALSE")),"independent mixed combinations preserved");
            List<String> orderedArms=rows.get("/argUnsafePrefix").items("OTHER_SINKS");
            check(orderedArms.size()==2
                    &&orderedArms.stream().anyMatch(v->v.contains("phone")&&v.contains("로그 인자 #1")&&v.contains("FALSE"))
                    &&orderedArms.stream().anyMatch(v->v.contains("email")&&v.contains("로그 인자 #2")&&v.contains("TRUE")),
                    "first arm assignment executes before evaluating the second argument: "+orderedArms);
            check(rows.get("/argLastEffect").items("OTHER_SINKS").size()==1&&!rows.get("/argLastEffect").get("RES_PI").equals("Y"),"last arm assignment clears later return but preserves captured first argument");
            check(rows.get("/argFixedPrefix").items("OTHER_SINKS").size()==1&&rows.get("/argFixedPrefix").get("OTHER_SINKS").contains("로그 인자 #2"),"fixed prefix does not expose unreachable value");
            List<String> boxed=rows.get("/argBoxed").items("OTHER_SINKS");
            check(boxed.size()==2&&boxed.stream().allMatch(v->v.contains("TRUE")&&!v.contains("FALSE"))
                    &&boxed.stream().anyMatch(v->v.contains("phone")&&v.contains("로그 인자 #1"))
                    &&boxed.stream().anyMatch(v->v.contains("email")&&v.contains("로그 인자 #2")),
                    "boxed operand preserves the true arm in both arguments: "+boxed);
            check(rows.get("/argBoxedCatch").get("RES_PI").equals("Y")&&rows.get("/argBoxedCatch").get("CLASS_REASON").contains("CATCH"),
                    "known null Boolean enters catch before evaluating either arm");
            check(rows.get("/argImpure").get("OTHER_SINKS").isEmpty()
                    &&rows.get("/argImpure").get("DIAGNOSTICS").contains("부작용 가능 삼항 조건식"),
                    "unresolved condition call cannot furnish an argument origin");
            check(rows.get("/argEncoded").items("OTHER_SINKS").size()==2&&rows.get("/argEncoded").get("OTHER_SINKS").contains("ENCODED")&&rows.get("/argEncoded").get("OTHER_SINKS").contains("ORIGINAL"),"encoded and original argument branches separate");
            check(rows.get("/argReturn").get("RES_CREDIT").equals("Y")&&rows.get("/argReturn").get("CLASS_REASON").contains("TERNARY ARG"),"service return with conditional argument");
            check(rows.get("/argInitializer").get("RES_PI").equals("Y")&&rows.get("/argInitializer").get("CLASS_REASON").contains("TRUE"),"initializer call with conditional argument");
            check(rows.get("/argSuffix").items("OTHER_SINKS").size()==1&&rows.get("/argSuffix").get("OTHER_SINKS").contains("TRUE"),"suffix assignment does not erase captured argument or leave stale origin");
            // 독립 정답: 상호 모순 조건, 실제 중첩 호출, 피호출자 분기 및 스코프 격리.
            for(String route:Arrays.asList("/correlatedIf","/correlatedStatements","/correlatedArg","/nestedContradiction","/calleePriorCondition","/unsafeNested"))
                check(rows.get(route).get("OTHER_SINKS").isEmpty(),route+" impossible or unsafe origin excluded");
            List<String> postCall=rows.get("/argThenIf").items("OTHER_SINKS");
            check(postCall.size()==1&&postCall.get(0).contains("TERNARY ARG")
                    &&postCall.get(0).contains("NORMAL")&&postCall.get(0).contains("IF")
                    &&!postCall.get(0).contains("FALSE"),"call constraint survives only the feasible normal continuation: "+postCall);
            check(rows.get("/nestedDynamic").items("OTHER_SINKS").size()==1&&rows.get("/nestedDynamic").get("OTHER_SINKS").contains("TERNARY NESTED")&&rows.get("/nestedDynamic").get("OTHER_SINKS").contains("TRUE"),"nested service argument");
            check(rows.get("/nestedEncodedDynamic").items("OTHER_SINKS").size()==1&&rows.get("/nestedEncodedDynamic").get("OTHER_SINKS").contains("ENCODED"),"nested encoding with dynamic origin");
            check(rows.get("/nestedBoth").items("OTHER_SINKS").size()==4&&rows.get("/nestedBoth").items("OTHER_SINKS").stream().filter(v->v.contains("phone")).count()==2,"nested independent conditions");
            check(!rows.get("/calleeLiteralFalse").get("RES_PI").equals("Y"),"literal false callee return");
            check(rows.get("/calleeLiteralTrue").get("RES_PI").equals("Y"),"literal true callee return");
            check(rows.get("/calleeNegated").get("RES_PI").equals("Y")&&rows.get("/calleeNegated").get("CLASS_REASON").contains("CALL BOOL")&&rows.get("/calleeNegated").get("CLASS_REASON").contains("TRUE"),"negated actual boolean argument");
            check(rows.get("/calleeNested").items("OTHER_SINKS").size()==1&&rows.get("/calleeNested").get("OTHER_SINKS").contains("CALL BOOL"),"nested conditional callee return");
            check(rows.get("/calleeForward").get("RES_PI").equals("Y")&&rows.get("/calleeForward").get("CLASS_REASON").contains("IF"),"known condition forwarded across two calls");
            check(rows.get("/calleeSelectedBool").get("RES_PI").equals("Y")&&rows.get("/calleeSelectedBool").get("CLASS_REASON").contains("FALSE")&&!rows.get("/calleeSelectedBool").get("CLASS_REASON").contains("TRUE"),"selected boolean literal passed to callee");
            for(String route:Arrays.asList("/calleeBoxed","/calleeMutated","/callerMutated"))
                check(!rows.get(route).get("RES_PI").equals("Y")&&!rows.get(route).get("CLASS_REASON").contains("CALL BOOL"),route+" no unstable condition assumption");
            check(rows.get("/calleeScope").get("RES_PI").equals("Y")&&rows.get("/calleeScope").get("CLASS_REASON").contains("TRUE"),"callee parameter cannot overwrite caller facts");
            check(rows.get("/calleeTwoOrigins").items("OTHER_SINKS").size()==2&&rows.get("/calleeTwoOrigins").items("OTHER_SINKS").stream().anyMatch(v->v.contains("phone")&&v.contains("TRUE"))&&rows.get("/calleeTwoOrigins").items("OTHER_SINKS").stream().anyMatch(v->v.contains("email")&&v.contains("FALSE")),"different callee return origins remain separate");
            check(!rows.get("/recursive").get("RES_PI").equals("Y")&&rows.get("/recursive").get("DIAGNOSTICS").contains("재귀·순환"),"recursive return unresolved with diagnosis");
            check("Y".equals(rows.get("/boundedRecursion").get("RES_PI"))&&!rows.get("/boundedRecursion").get("DIAGNOSTICS").contains("재귀·순환"),"bounded recursive frame returns its source through the base case");
            check(rows.get("/slotOverwrite").get("OTHER_SINKS").isEmpty(),"explicit field and array overwrites clear the aliased origins");
            check(rows.get("/constructorLimit").get("OTHER_SINKS").contains("파일 경로 후보"),"constructor evaluated completely");
            // 제한을 낮춰 조합 폭발 시 분석이 중단되고 정상 결과로 합류하지 않는지 검증한다.
            Path limitConfig=root.resolve("qa-limit.yml");
            Files.write(limitConfig,"analysis:\n  maxPathsPerEntry: 3\n".getBytes(StandardCharsets.UTF_8));
            Settings limited=Settings.load(root,Collections.singletonMap("--global-config",limitConfig.toString()));
            JavaSourceAnalyzer.Result bounded=new JavaSourceAnalyzer(limited).analyze(new SourceScanner().scan(root,limited),null);
            Row boundedRow=bounded.rows.stream().filter(r->r.get("PATH").equals("/argIndependent")).findFirst().orElseThrow(AssertionError::new);
            check(boundedRow.get("DIAGNOSTICS").contains("탐색 상한 도달"),"multi-argument budget explicitly diagnosed");
            check(boundedRow.get("OTHER_SINKS").isEmpty()&&!boundedRow.get("LOG_PRIV").equals("Y"),"unvisited paths not asserted");
            // 호출의 첫 인자 원천은 이미 수집했더라도 나머지 인자 평가가 미완료이면 로그 호출은 미확인이다.
            Files.write(limitConfig,"analysis:\n  maxPathsPerEntry: 6\n".getBytes(StandardCharsets.UTF_8));
            Settings interrupted=Settings.load(root,Collections.singletonMap("--global-config",limitConfig.toString()));
            JavaSourceAnalyzer.Result incomplete=new JavaSourceAnalyzer(interrupted).analyze(new SourceScanner().scan(root,interrupted),null);
            Row incompleteRow=incomplete.rows.stream().filter(r->r.get("PATH").equals("/argMultiple")).findFirst().orElseThrow(AssertionError::new);
            check(incompleteRow.get("DIAGNOSTICS").contains("탐색 상한 도달")&&incompleteRow.get("OTHER_SINKS").isEmpty(),"incomplete call cannot publish captured first argument");
            Row nestedLimit=incomplete.rows.stream().filter(r->r.get("PATH").equals("/nestedBoth")).findFirst().orElseThrow(AssertionError::new);
            check(nestedLimit.get("DIAGNOSTICS").contains("탐색 상한 도달")&&nestedLimit.get("OTHER_SINKS").isEmpty(),"nested plan stops before sink");
            Row constructorLimit=bounded.rows.stream().filter(r->r.get("PATH").equals("/constructorLimit")).findFirst().orElseThrow(AssertionError::new);
            check(constructorLimit.get("DIAGNOSTICS").contains("탐색 상한 도달")&&!constructorLimit.get("OTHER_SINKS").contains("파일 경로 후보"),"incomplete constructor cannot publish first argument");
            Files.write(root.resolve("Control.java"),("package fixture; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; @RestController class Control {Logger log; "
                +"@GetMapping(\"/switch\") void sw(@RequestParam int mode,@RequestParam String phone,@RequestParam String email){String x=phone;switch(mode){case 1:x=email;break;case 2:x=\"fixed\";break;default:break;}log.info(x);} "
                +"@GetMapping(\"/switchFixed\") void swFixed(@RequestParam String phone){switch(1){case 1:break;default:log.info(phone);break;}} "
                +"@GetMapping(\"/switchFall\") void swFall(@RequestParam String phone,@RequestParam int mode){switch(mode){case 1:log.info(phone);case 2:break;}log.info(phone);} "
                +"@GetMapping(\"/for\") void loop(@RequestParam String phone){for(int i=0;i<2;i++){log.info(phone);}} "
                +"@GetMapping(\"/forClear\") void clear(@RequestParam String phone){for(int i=0;i<2;i++){phone=\"fixed\";}log.info(phone);} "
                +"@GetMapping(\"/forUnknown\") void unknown(@RequestParam String phone,@RequestParam int n){for(int i=0;i<n;i++){phone=\"fixed\";}log.info(phone);} "
                +"@GetMapping(\"/contradiction\") void impossible(@RequestParam String phone,@RequestParam boolean a){if(a&&!a){log.info(phone);}} "
                +"@GetMapping(\"/conjunction\") void conjunction(@RequestParam String phone,@RequestParam boolean a,@RequestParam boolean b){if(a&&b){if(!a)log.info(phone);}} "
                +"@GetMapping(\"/disjunction\") void disjunction(@RequestParam String phone,@RequestParam boolean a,@RequestParam boolean b){if(a||b){}else{if(a)log.info(phone);}} "
                +"@GetMapping(\"/compoundCallee\") void compound(@RequestParam String phone,@RequestParam boolean a,@RequestParam boolean b){if(!a)log.info(select(phone,a,b));} "
                +"@GetMapping(\"/compoundPositive\") void compoundPositive(@RequestParam String phone,@RequestParam boolean a,@RequestParam boolean b){log.info(select(phone,a,b));} "
                +"String select(String value,boolean x,boolean y){if(x&&y)return value;return \"fixed\";} }").getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row r:result.rows)if(r.get("ROW_TYPE").equals("API"))rows.put(r.get("PATH"),r);
            check(rows.get("/switch").items("OTHER_SINKS").size()==2&&rows.get("/switch").items("OTHER_SINKS").stream().anyMatch(v->v.contains("email")&&v.contains("CASE #1"))&&rows.get("/switch").items("OTHER_SINKS").stream().anyMatch(v->v.contains("phone")&&v.contains("DEFAULT")),"switch independent break cases");
            check(rows.get("/switchFixed").get("OTHER_SINKS").isEmpty(),"literal switch unreachable default");
            check(rows.get("/switchFall").items("OTHER_SINKS").size()==4&&rows.get("/switchFall").get("OTHER_SINKS").contains("NO_MATCH"),"fall-through and unmatched path");
            check(rows.get("/for").items("OTHER_SINKS").size()==2&&rows.get("/for").get("OTHER_SINKS").contains("FOR"),"fixed count loop");
            check(rows.get("/forClear").get("OTHER_SINKS").isEmpty(),"loop assignment clears origin");
            check(rows.get("/forUnknown").items("OTHER_SINKS").size()==1&&rows.get("/forUnknown").get("OTHER_SINKS").contains("FALSE")&&rows.get("/forUnknown").get("DIAGNOSTICS").contains("동적 반복"),"dynamic zero-iteration path retains source; cleared path does not");
            for(String path:Arrays.asList("/contradiction","/conjunction","/disjunction"))check(rows.get(path).get("OTHER_SINKS").isEmpty(),"impossible boolean path "+path);
            check(rows.get("/compoundCallee").get("OTHER_SINKS").isEmpty(),"callee compound condition excludes caller contradiction");
            check(rows.get("/compoundPositive").items("OTHER_SINKS").size()==1&&rows.get("/compoundPositive").get("OTHER_SINKS").contains("TRUE"),"callee compound positive path");
            // 독립 정답: 실행 경로의 break/continue/finally 의미와 원천을 대조한다.
            Files.write(root.resolve("LoopTransfers.java"),("package fixture; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; @RestController class LoopTransfers {Logger log; "
                +"@GetMapping(\"/forBreak\") String a(@RequestParam String phoneNo){for(int i=0;i<3;i++){phoneNo=\"fixed\";break;}return phoneNo;} "
                +"@GetMapping(\"/forContinue\") void b(@RequestParam String phoneNo){for(int i=0;i<2;i++){log.info(phoneNo);continue;}} "
                +"@GetMapping(\"/whileBreak\") String c(@RequestParam String phoneNo){while(true){phoneNo=\"fixed\";break;}return phoneNo;} "
                +"@GetMapping(\"/whileFalse\") String d(@RequestParam String phoneNo,@RequestParam boolean flag){if(!flag){while(flag){phoneNo=\"fixed\";}return phoneNo;}return \"fixed\";} "
                +"@GetMapping(\"/whileUnknown\") void e(@RequestParam String phoneNo,@RequestParam boolean flag){while(flag){phoneNo=\"fixed\";break;}log.info(phoneNo);} "
                +"@GetMapping(\"/doFalse\") String f(@RequestParam String phoneNo){do{phoneNo=\"fixed\";}while(false);return phoneNo;} "
                +"@GetMapping(\"/finallyBreak\") String g(@RequestParam String phoneNo){while(true){try{break;}finally{phoneNo=\"fixed\";}}return phoneNo;} "
                +"@GetMapping(\"/finallyOverride\") String h(@RequestParam String phoneNo){while(true){try{return phoneNo;}finally{break;}}return \"fixed\";} "
                +"@GetMapping(\"/switchContinue\") void j(@RequestParam String phoneNo){for(int i=0;i<2;i++){switch(1){case 1:continue;default:break;}log.info(phoneNo);}} "
                +"@GetMapping(\"/nestedBreak\") String k(@RequestParam String phoneNo){for(int i=0;i<2;i++){switch(1){case 1:break;default:phoneNo=\"fixed\";}phoneNo=\"fixed\";}return phoneNo;} "
                +"@GetMapping(\"/loopLimit\") void l(@RequestParam String phoneNo,@RequestParam boolean flag){while(flag){}log.info(phoneNo);} "
                +"@GetMapping(\"/directFact\") String m(@RequestParam String phoneNo){String value=phoneNo;return value;} "
                +"@GetMapping(\"/label\") String n(@RequestParam String phoneNo){outer:while(true){break outer;}return phoneNo;} "
                +"@GetMapping(\"/orContradiction\") void o(@RequestParam String phoneNo,@RequestParam boolean a,@RequestParam boolean b){if(a||b){if(!a&&!b)log.info(phoneNo);}} "
                +"@GetMapping(\"/andContradiction\") void p(@RequestParam String phoneNo,@RequestParam boolean a,@RequestParam boolean b){if(a&&b){}else{if(a&&b)log.info(phoneNo);}} "
                +"@GetMapping(\"/orRefine\") void q(@RequestParam String phoneNo,@RequestParam boolean a,@RequestParam boolean b){if(a||b){if(!a){if(!b)log.info(phoneNo);}}} "
                +"@GetMapping(\"/orArguments\") void r(@RequestParam String phoneNo,@RequestParam boolean a,@RequestParam boolean b){if(a||b){log.info(a?\"fixed\":phoneNo,b?\"fixed\":phoneNo);}} "
                +"@GetMapping(\"/orReturn\") String s(@RequestParam String phoneNo,@RequestParam boolean a,@RequestParam boolean b){if(a||b)return !a&&!b?phoneNo:\"fixed\";return \"fixed\";} }").getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row r:result.rows)if(r.get("ROW_TYPE").equals("API"))rows.put(r.get("PATH"),r);
            for(String path:Arrays.asList("/forBreak","/whileBreak","/doFalse","/finallyBreak","/finallyOverride","/nestedBreak"))check(!rows.get(path).get("RES_PI").equals("Y"),"overwritten or overridden return "+path);
            check(rows.get("/forContinue").items("OTHER_SINKS").size()==2,"continue preserves each iteration");
            check(rows.get("/whileFalse").get("RES_PI").equals("Y"),"false loop retains origin");
            check(rows.get("/whileUnknown").items("OTHER_SINKS").size()==1&&rows.get("/whileUnknown").get("OTHER_SINKS").contains("FALSE"),"zero iteration retains origin only");
            check(rows.get("/switchContinue").get("OTHER_SINKS").isEmpty(),"continue escapes switch to nearest loop");
            check(rows.get("/loopLimit").items("OTHER_SINKS").size()==1&&rows.get("/loopLimit").get("DIAGNOSTICS").contains("반복 종료 경로 미해결"),"nonterminating path does not reach following sink");
            check(rows.get("/label").get("RES_PI").equals("Y")&&!rows.get("/label").get("DIAGNOSTICS").contains("제어 이전 대상 미해결"),"labelled break reaches enclosing loop exit");
            for(String path:Arrays.asList("/orContradiction","/andContradiction","/orRefine"))check(rows.get(path).get("OTHER_SINKS").isEmpty(),"relational boolean contradiction "+path);
            check(rows.get("/orArguments").items("OTHER_SINKS").size()==2,"correlated argument branches exclude impossible all-false case");
            check(!rows.get("/orReturn").get("RES_PI").equals("Y"),"conditional return excludes contradictory source");
            Row direct=rows.get("/directFact");
            check(direct.flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("value")),"direct alias has typed fact");
            check(direct.flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.startsWith("반환식")),"direct return has typed fact");
            for(JavaSourceAnalyzer.FlowFact fact:direct.flowFacts)check(direct.get("DATA_FLOW").contains(fact.id),"flow ID in projection");
            Files.write(root.resolve("Exceptions.java"),("package fixture; import org.springframework.web.bind.annotation.*; import org.slf4j.Logger; @RestController class Exceptions {Logger log; "
                +"@GetMapping(\"/catch\") String caught(@RequestParam String phoneNo){try{throw new IllegalArgumentException();}catch(IllegalArgumentException e){return phoneNo;}} "
                +"@GetMapping(\"/catch-order\") String first(@RequestParam String phoneNo){try{throw new NumberFormatException();}catch(IllegalArgumentException e){return \"fixed\";}catch(RuntimeException e){return phoneNo;}} "
                +"@GetMapping(\"/catch-union\") String union(@RequestParam String phoneNo){try{throw new IllegalStateException();}catch(IllegalArgumentException|IllegalStateException e){return phoneNo;}} "
                +"@GetMapping(\"/catch-finally\") String fin(@RequestParam String phoneNo){try{throw new IllegalArgumentException();}catch(Exception e){return phoneNo;}finally{return \"fixed\";}} "
                +"@GetMapping(\"/catch-null\") String nullThrown(@RequestParam String phoneNo){try{throw null;}catch(NullPointerException e){return phoneNo;}} "
                +"@GetMapping(\"/catch-nested\") String nested(@RequestParam String phoneNo){try{try{throw new IllegalArgumentException();}finally{}}catch(Exception e){return phoneNo;}} "
                +"@GetMapping(\"/catch-dynamic\") String dynamic(@RequestParam String phoneNo,RuntimeException x){try{throw x;}catch(Exception e){return phoneNo;}} "
                +"@GetMapping(\"/catch-no-throw\") String noThrow(@RequestParam String phoneNo){try{return \"fixed\";}catch(Exception e){return phoneNo;}} "
                +"@GetMapping(\"/catch-shadow\") String shadow(@RequestParam String phoneNo){try{throw new Fake.IllegalArgumentException();}catch(RuntimeException e){return phoneNo;}} "
                +"@GetMapping(\"/catch-custom\") String custom(@RequestParam String phoneNo){try{throw new ChildFailure();}catch(BaseFailure e){return phoneNo;}} "
                +"@GetMapping(\"/catch-custom-order\") String customOrder(@RequestParam String phoneNo){try{throw new ChildFailure();}catch(BaseFailure e){return \"fixed\";}catch(Exception e){return phoneNo;}} "
                +"@GetMapping(\"/catch-unrelated\") String unrelated(@RequestParam String phoneNo){try{throw new ChildFailure();}catch(java.lang.IllegalArgumentException e){return phoneNo;}} "
                +"@GetMapping(\"/catch-external\") String external(@RequestParam String phoneNo){try{throw new ExternalFailure();}catch(Exception e){return phoneNo;}} "
                +"static class Fake{static class IllegalArgumentException extends RuntimeException{}} static class BaseFailure extends RuntimeException{} static class ChildFailure extends BaseFailure{} static class ExternalFailure extends unknown.ExternalException{} }").getBytes(StandardCharsets.UTF_8));
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row r:result.rows)if(r.get("ROW_TYPE").equals("API"))rows.put(r.get("PATH"),r);
            for(String route:Arrays.asList("/catch","/catch-union","/catch-null","/catch-nested","/catch-shadow","/catch-custom","/catch-dynamic"))check(rows.get(route).get("RES_PI").equals("Y")&&rows.get(route).get("CLASS_REASON").contains("CATCH"),route+" explicit exception path");
            for(String route:Arrays.asList("/catch-order","/catch-finally","/catch-no-throw","/catch-custom-order","/catch-unrelated"))check(!rows.get(route).get("RES_PI").equals("Y"),route+" impossible return excluded");
            check(rows.get("/catch-external").get("RES_PI").equals("U")
                    &&rows.get("/catch-external").get("DIAGNOSTICS").contains("catch 대상 예외 타입 미확정"),"unresolved external handler remains a candidate");
            check(!rows.get("/catch-dynamic").get("DIAGNOSTICS").contains("catch 대상 예외 타입 미확정"),"declared RuntimeException and null both match Exception");
            System.out.println("Branch flow checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
