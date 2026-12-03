package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.SqlSourceAnalyzer;
import io.javaapplicationanalyzer.model.Inventory;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.file.Paths;
import java.util.*;

/** 중첩 DTO의 실제 요청 필드, 별칭, 가변 객체 무효화 및 미확인 경계를 검증한다. */
public final class NestedDtoFlowTest {
    private static int checks;
    /** 정답을 벗어나면 즉시 실패한다. */
    private static void check(boolean result,String label){if(!result)throw new AssertionError(label);checks++;}
    /** 합성 소스의 실행이 아니라 제품 분석기를 실제 실행한다. */
    public static void main(String[] args)throws Exception{
        Inventory inventory=new SourceScanner().scan(Paths.get("src/test/fixtures/nested-dto").toRealPath());
        JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(inventory,null);
        SqlSourceAnalyzer sql=new SqlSourceAnalyzer();List<Row> sqlRows=sql.analyze(inventory,result.diagnostics);sqlRows.addAll(result.sqlRows);sql.link(result.rows,sqlRows);
        Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
        check(result.failed==0&&rows.size()==119,"119 API declarations");
        for(String path:Arrays.asList("/diamondVar","/diamondAssignment","/diamondInvocation","/diamondParentTarget","/diamondReturn","/diamondRecord",
                "/diamondExpandedVarargs","/diamondFixedVarargs","/diamondOverload","/diamondPhase","/diamondGenericConstructor",
                "/diamondCompetingGeneric","/diamondShadowedVariable","/diamondBoundRejection"))
            check(rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" preserves the typed constructor effect through the selected getter: "+rows.get(path).get("DIAGNOSTICS"));
        check(rows.get("/diamondBoundRejection").flowFacts.stream().noneMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자")),
                "inapplicable bound cannot publish the other constructor effect");
        for(String name:Arrays.asList("/recordCondition","/recordPatternScalar","/recordPatternNull")){
            Row recordCondition=rows.get(name);
            check(recordCondition.flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                    &&recordCondition.flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    name+" uses the authoritative heap component value in the condition");
        }
        for(String name:Arrays.asList("/switchNumericPromotion","/switchYieldUnbox","/switchInvocation","/switchInvocationUnbox",
                "/switchConstructor","/switchImplicitConstructor","/switchNestedResult","/switchCondition","/switchBoxedSelector",
                "/switchComputedSelector","/switchCaseFacts","/switchStringChoice")){
            Row row=rows.get(name);
            check(row.flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                    &&row.flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    name+" converts the selected result before continuing: "+row.get("DIAGNOSTICS"));
        }
        for(String name:Arrays.asList("/switchNullSelector","/switchNullLabel")){
            Row row=rows.get(name);
            check(row.flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자")&&f.condition.contains("NULL"))
                    &&row.flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")&&!f.condition.contains("NULL"))
                    &&row.flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")&&f.condition.contains("NULL")),
                    name+" keeps null and non-null origins separate: "+row.get("OTHER_SINKS"));
        }
        for(String path:Arrays.asList("/chain","/field","/mixed","/alias","/repeat","/encoded","/branch","/snapshot")){
            Row r=rows.get(path);
            check(r.get("OTHER_SINKS").contains("body.contact.phone_no"),path+" nested wire field");
            check(r.get("LOG_PRIV").equals("Y")&&r.get("ISSUES").contains("PRIVACY_LOG"),path+" privacy log candidate");
        }
        check(rows.get("/return").get("RES_CREDIT").equals("Y")&&rows.get("/return").get("RESPONSE").contains("body.contact.credit_score"),"nested credit response");
        check(rows.get("/service").get("OTHER_SINKS").contains("body.contact.credit_score")&&rows.get("/service").get("ISSUES").contains("PRIVACY_CACHE"),"nested object across method");
        check(rows.get("/repeat").get("ISSUES").contains("PRIVACY_CACHE"),"pure chained getter retains other field");
        check(rows.get("/encoded").get("OTHER_SINKS").contains("ENCODED"),"nested encoding");
        check(rows.get("/http").get("EXT_PRIV").equals("Y")&&rows.get("/http").get("EXT_OUT").contains("body.contact.credit_score"),"nested credit HTTP body");
        Row fluent=rows.get("/fluentHeap");
        check(fluent.flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                &&fluent.flowFacts.stream().noneMatch(f->f.source.equals("body.contact.phone_no")&&f.destination.equals("로그 인자")),
                "transport heap slots: "+fluent.get("OTHER_SINKS")+" / "+fluent.get("DIAGNOSTICS"));
        check(fluent.flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                "a repeated field comparison retains the earlier non-null proof");
        String finallyExits=rows.get("/fluentFinally").get("OTHER_SINKS");
        check(finallyExits.contains("email")&&finallyExits.contains("NORMAL")&&finallyExits.contains("THROW"),
                "transport normal and abrupt exits both execute finally: "+finallyExits);
        Row nullBinding=rows.get("/nullBinding");
        check(nullBinding.flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                &&nullBinding.flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                "a proven null binding does not publish its previous request origin");
        Row partialWrite=rows.get("/unknownFieldValue");
        check(partialWrite.flowFacts.stream().noneMatch(f->f.source.equals("body.contact.phone_no")&&f.destination.equals("로그 인자"))
                &&partialWrite.flowFacts.stream().anyMatch(f->f.source.equals("body.contact.credit_score")&&f.destination.equals("로그 인자"))
                &&partialWrite.flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자")),
                "unknown field write: "+partialWrite.get("OTHER_SINKS")+" / "+partialWrite.get("DIAGNOSTICS"));
        check(rows.get("/branch").get("OTHER_SINKS").contains("TRUE"),"branch evidence");
        for(String path:Arrays.asList("/mutateParent","/mutateChild","/mutateChain","/mutateField","/staticGetter","/ignored","/readOnly","/collision","/custom","/unbound","/constant")){
            Row r=rows.get(path);check(!r.get("ISSUES").contains("PRIVACY_LOG")&&!r.get("LOG_PRIV").equals("Y"),path+" no stale or excluded field");
        }
        check(rows.get("/mutateParent").get("DIAGNOSTICS").contains("복합 객체 변경 가능성"),"mutation diagnostic");
        check(rows.get("/constructor").get("LOG_PRIV").equals("Y"),"constructor leaves the captured child reference intact");
        check(rows.get("/constructor").flowFacts.stream().filter(f->f.source.equals("body.contact.phone_no")
                &&f.destination.equals("로그 인자")).map(f->f.evidence).distinct().count()==1,"only the captured child retains the request origin after the parent slot becomes null");
        check(rows.get("/chain").get("DATA_FLOW").contains("DTO getter 직접 반환"),"getter evidence");
        check(rows.get("/field").flowFacts.stream().anyMatch(f->f.source.equals("body.contact.phone_no")
                &&f.destination.equals("DTO 선언 필드 직접 참조")),"external field evidence retains the declared wire path");
        check(rows.get("/return").get("REQ_CREDIT").equals("Y"),"request declaration classification retained");
        Row mapper=rows.get("/mapper");
        check(mapper.get("DB_WRITE").contains("요청 body.contact.phone_no (String) → fixture.Mapper.save @Param(data.contact.phone) → MEMBER.PHONE"),"SQL bean name differs from JSON wire name");
        check(mapper.get("DB_WRITE").contains("요청 body.contact.credit_score (int) → fixture.Mapper.save @Param(data.contact.score) → MEMBER.SCORE"),"nested credit column binding");
        check(mapper.get("DB_WRITE").contains("CREDIT=Y")&&mapper.get("DB_CLEAR").equals("U"),"credit classification and runtime limit");
        for(String path:Arrays.asList("/mapperAlias","/mapperMutated","/mapperWrongGetter"))check(!rows.get(path).get("DB_MAPPING").contains("요청 body"),path+" no incorrect nested SQL connection");
        for(String path:Arrays.asList("/localCtor","/localField","/localSetter","/localService","/localFactory","/localIndependent","/localEscape","/localCast","/localOverload")){
            Row r=rows.get(path);check(r.get("LOG_PRIV").equals("Y")&&r.get("OTHER_SINKS").contains("phoneNo"),path+" local mapping source");
        }
        for(String path:Arrays.asList("/localClear","/localUnknown","/localReassign","/localOtherOverload")){
            Row r=rows.get(path);check(!r.get("LOG_PRIV").equals("Y")&&!r.get("OTHER_SINKS").contains("phoneNo"),path+" no stale local source");
        }
        Row localBranch=rows.get("/localBranch");check(localBranch.get("LOG_PRIV").equals("Y")&&localBranch.get("OTHER_SINKS").contains("FALSE")&&!localBranch.get("OTHER_SINKS").contains("TRUE"),"branch-local object snapshot");
        check(rows.get("/localCopy").get("RES_PI").equals("Y"),"immutable scalar copy survives object change");
        check(rows.get("/localCredit").get("RES_CREDIT").equals("Y"),"credit field return");
        check(rows.get("/localMapper").get("DB_WRITE").contains("요청 phoneNo (String) → fixture.Mapper.saveLocal @Param(data.phone) → MEMBER.PHONE"),"local object mapper binding");
        for(String path:Arrays.asList("/localResponse","/localWrapper"))check(rows.get(path).get("RES_PI").equals("Y")&&rows.get(path).get("RESPONSE").contains("요청 원천 phoneNo"),path+" actual serialized field origin");
        for(String path:Arrays.asList("/localWrapperChanged","/localResponseIgnored"))check(!rows.get(path).get("RESPONSE").contains("요청 원천 phoneNo")&&!rows.get(path).get("RES_PI").equals("Y"),path+" no stale or ignored response source");
        check(rows.get("/localConditionalCtor").get("OTHER_SINKS").contains("TRUE")&&!rows.get("/localConditionalCtor").get("OTHER_SINKS").contains("FALSE"),"conditional constructor path");
        check(rows.get("/localEncodedSetter").get("OTHER_SINKS").contains("phoneNo / ENCODED"),"setter preserves transformed origin");
        for(String path:Arrays.asList("/externalWrite","/externalCall","/externalExceptionalWrite")){
            Row row=rows.get(path);
            check(row.get("LOG_PRIV").equals("Y")&&row.get("OTHER_SINKS").contains("phoneNo")
                    &&!row.get("OTHER_SINKS").contains("body.phone"),path+" sees committed slot through the original alias");
        }
        check(!rows.get("/externalClear").get("OTHER_SINKS").contains("body.phone"),"an explicitly cleared external slot cannot reseed its input");
        check(!rows.get("/externalAliasingUnknown").get("LOG_PRIV").equals("Y"),"potentially shared slots do not retain a stale origin");
        for(String path:Arrays.asList("/externalAliasedGeneric","/externalAliasedGenericThrow")){
            Row row=rows.get(path);
            check(row.flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" definite receiver retains its written origin");
            check(row.flowFacts.stream().noneMatch(f->f.source.equals("body.right.phone_no")&&f.destination.equals("로그 인자")),
                    path+" potential alias loses its stale slot");
        }
        check(rows.get("/externalAliasedGeneric").get("OTHER_SINKS").contains("body.right.credit_score"),
                "a potential alias keeps its unrelated slots");
        for(String path:Arrays.asList("/capturedCarrier","/genericRequestDto"))
            check(rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" retains the concrete request object across the generic binding");
        check(rows.get("/boundedThrow").flowFacts.stream().anyMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")
                &&f.condition.contains("CATCH")&&!f.condition.contains("POSSIBLE CATCH")),
                "both the declared exception subtype and null throw reach Exception with the published write");
        for(String path:Arrays.asList("/genericOverloadBody","/genericOverloadConstructor","/genericOverloadDelegate"))
            check(rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                    &&rows.get(path).flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" keeps declaration-time overload selection across generic execution");
        Row delegated=rows.get("/genericOverloadDelegate");
        check(delegated.callFacts.stream().anyMatch(c->c.callee.endsWith(".GenericChoice.<init>(MutableRequest,T,String)"))
                &&delegated.callFacts.stream().anyMatch(c->c.caller.contains(".GenericChoice.<init>(")
                    &&c.callee.endsWith(".Choice.<init>(MutableRequest,Object,String)"))
                &&delegated.callFacts.stream().noneMatch(c->c.callee.endsWith(".Choice.<init>(MutableRequest,String,String)")),
                "the call graph links allocation and delegation to the same declaration as the heap effect");
        for(String path:Arrays.asList("/numericConditional","/numericConditionalUnbox"))
            check(rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                    &&rows.get(path).flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" applies the conditional type before boxing and preserves the selected arm's completion");
        for(String path:Arrays.asList("/boxedShiftOverload","/boxedUnaryException","/factoryVarOverload","/genericVarOverload"))
            check(rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                    &&rows.get(path).flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" uses the same declared operand type for overload resolution and execution");
        for(String path:Arrays.asList("/namedConditionalConstant","/overflowConditionalConstant","/runtimeConditionalInt"))
            check(rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                    &&rows.get(path).flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" applies only Java-width compile-time constants to narrowing");
        for(String path:Arrays.asList("/qualifiedCondition","/boxedConditionException"))
            check(rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                    &&rows.get(path).flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" consumes the actual condition call exit before branching");
        for(String path:Arrays.asList("/factoryVarOverload","/genericVarOverload","/conditionalVarOverload","/switchVarOverload"))
            check(rows.get(path).callFacts.stream().anyMatch(c->c.callee.endsWith(".chooseVar(VarBase,MutableRequest,String,String)"))
                    &&rows.get(path).callFacts.stream().noneMatch(c->c.callee.endsWith(".chooseVar(VarSubtype,MutableRequest,String,String)")),
                    path+" publishes the declaration-time target rather than a runtime subclass overload");
        for(String path:Arrays.asList("/constructorGuard","/delegatedGuard"))
            check(rows.get(path).flowFacts.stream().anyMatch(f->f.source.equals("email")&&f.destination.equals("로그 인자"))
                    &&rows.get(path).flowFacts.stream().noneMatch(f->f.source.equals("phoneNo")&&f.destination.equals("로그 인자")),
                    path+" projects the constructor's branch guard back to the evaluated caller binding");
        Set<String> rebound=new HashSet<>();
        rows.get("/reboundConstructorArgument").flowFacts.stream().filter(f->f.destination.equals("로그 인자"))
                .forEach(f->rebound.add(f.source));
        check(rebound.equals(new HashSet<>(Arrays.asList("email","phoneNo"))),
                "the earlier evaluated constructor argument remains independent of the later reassignment");
        check(rows.get("/externalResponse").get("RESPONSE").contains("요청 원천 phoneNo")
                &&!rows.get("/externalResponse").get("RESPONSE").contains("요청 원천 body.phone"),"response reads the modified request slot");
        check(rows.get("/externalMapper").get("DB_WRITE").contains("요청 phoneNo (String) → fixture.Mapper.save @Param(data.contact.phone) → MEMBER.PHONE"),
                "mapper reads the modified request slot");
        check(!rows.get("/externalRecursive").get("LOG_PRIV").equals("Y"),"an unexpanded recursive reference may alias the tracked root");
        check(!rows.get("/externalRecursiveWrite").get("LOG_PRIV").equals("Y"),"writing the root cannot certify an opaque alias's original value");
        check(rows.get("/polyConstructor").get("OTHER_SINKS").contains("phoneNo"),
                "constructor applies the Object target to the conditional without rerunning it");
        System.out.println("Nested DTO flow checks: "+checks+" passed");
    }
}
