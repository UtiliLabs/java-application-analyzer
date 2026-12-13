package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.config.JsonReader;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.Inventory;
import io.javaapplicationanalyzer.request.TestCasePlan;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 공통 SQL·소스·이슈의 역방향 관계와 요청 검증 계획을 실제 합성 소스로 검사한다. */
public final class ImpactAndPlanTest {
    private static int checks;
    private static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object value){return (Map<String,Object>)value;}
    @SuppressWarnings("unchecked") private static List<Map<String,Object>> list(Object value){return (List<Map<String,Object>>)value;}
    private static Row api(List<Row> rows,String path){return rows.stream().filter(r->r.get("PATH").equals(path)).findFirst().orElseThrow(AssertionError::new);}
    private static Map<String,Object> target(ImpactIndex.Result index,String kind,String label){return index.reverse.stream().filter(v->kind.equals(v.get("kind"))&&v.get("label").toString().contains(label)).findFirst().orElseThrow(AssertionError::new);}

    /** 실제 CLI 산출물까지 동일한 ID와 관계가 보존되는지 확인한다. */
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-impact").toRealPath(),source=Files.createDirectory(root.resolve("src"));
        try{
            String java="package example; import org.springframework.web.bind.annotation.*; import jakarta.validation.constraints.*; import org.apache.ibatis.annotations.Select; import java.security.MessageDigest; "
                +"@RestController class Controller { Service service; "
                +"@GetMapping(\"/a/{id}\") String a(@PathVariable long id,@RequestParam @Min(2) int page){return service.read(id);} "
                +"@GetMapping(\"/b\") String b(@RequestParam long id){return service.read(id);} "
                +"@GetMapping(\"/other\") String other(@RequestParam(required=false) String tag){return tag;} "
                +"@GetMapping(\"/unknown\") Object unknown(@RequestParam @Pattern(regexp=\"private-pattern\") String q){return null;} } "
                +"class Service { Mapper mapper; String read(long id){try {MessageDigest.getInstance(\"MD5\");}catch(Exception e){} return mapper.lookup(id);} } "
                +"interface Mapper { @Select(\"SELECT NAME FROM MEMBER WHERE ID = #{id}\") String lookup(long id); }";
            Files.write(source.resolve("Controller.java"),java.getBytes(StandardCharsets.UTF_8));
            Inventory inventory=new SourceScanner().scan(source);
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(inventory,"http://localhost:8080");
            SqlSourceAnalyzer sql=new SqlSourceAnalyzer();sql.link(result.rows,result.sqlRows);result.rows.addAll(result.sqlRows);
            Row a=api(result.rows,"/a/{id}"),b=api(result.rows,"/b"),other=api(result.rows,"/other"),unknown=api(result.rows,"/unknown");
            ImpactIndex.Result index=ImpactIndex.build(result.rows);
            Map<String,Object> shared=target(index,"SOURCE_METHOD","Service.read");
            check(result.symbols().stream().anyMatch(symbol->symbol.id.equals(shared.get("targetId"))&&symbol.name.equals("read")),"impact target preserves the original declaration symbol identity");
            check(shared.get("apiCount").equals(2),"shared service reverse count");
            check(new HashSet<>((Collection<?>)shared.get("apiIds")).equals(new HashSet<>(Arrays.asList(a.get("API_ID"),b.get("API_ID")))),"exact reverse entries");
            check(!((Collection<?>)shared.get("apiIds")).contains(other.get("API_ID")),"unrelated API not linked");
            check(target(index,"SQL","Mapper.lookup").get("apiCount").equals(2),"SQL reverse relation");
            check(target(index,"SQL_TABLE_SCOPE","MEMBER").get("apiCount").equals(2),"scoped table reverse relation");
            check(index.reverse.stream().anyMatch(v->v.get("kind").equals("FINDING")&&v.get("apiCount").equals(2)),"shared issue reverse count");
            check(index.relations.stream().anyMatch(v->v.get("kind").equals("SOURCE_METHOD")&&v.get("confidence").equals("CONFIRMED")&&v.get("from").equals(a.get("ENTRY_ID"))),"entry declaration direct proof");
            check(index.relations.stream().filter(v->v.get("to").equals(shared.get("targetId"))).allMatch(v->v.get("confidence").equals("INFERRED")),"call reachability remains candidate");
            check(a.get("CONTEXT").contains(shared.get("targetId").toString()),"master context same target ID");
            int size=a.items("CONTEXT").size();ImpactIndex.build(result.rows);check(a.items("CONTEXT").size()==size,"idempotent impact projection");
            for(Row r:Arrays.asList(a,b,other,unknown))TestCasePlan.populate(r);
            check(a.get("TEST_CASES").contains(" / NORMAL / ")&&a.get("TEST_CASES").contains(" / MISSING / ")&&a.get("TEST_CASES").contains(" / TYPE_MISMATCH / "),"normal, required and type cases");
            check(a.get("TEST_CASES").contains(" / BOUNDARY / ")&&a.get("TEST_CASES").contains("하한=2"),"actual numeric boundary declaration");
            check(!other.get("TEST_CASES").contains(" / MISSING / "),"optional field not treated required");
            check(unknown.get("TEST_CASES").contains("NORMAL_UNRESOLVED")&&!unknown.get("TEST_CASES").contains("private-pattern"),"unresolved pattern remains manual and secret-free");
            check(a.get("TEST_CASES").contains("미실행")&&!a.get("TEST_CASES").contains("HTTP 400"),"no fabricated runtime result");
            int cases=a.items("TEST_CASES").size();TestCasePlan.populate(a);check(a.items("TEST_CASES").size()==cases,"idempotent case projection");
            Path out=root.resolve("out");int code=JaaCli.run(new String[]{"--source",source.toString(),"--output",out.toString(),"--format","json,xlsx,html","--base-url","http://localhost:8080"},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));
            check(code==3,"partial status retained");Map<String,Object> model=map(JsonReader.parse(new String(Files.readAllBytes(out.resolve("analysis-result.json")),StandardCharsets.UTF_8)));
            check(list(model.get("relations")).size()==index.relations.size(),"serialized relations count");
            check(list(model.get("reverseImpact")).stream().anyMatch(v->v.get("targetId").equals(shared.get("targetId"))&&v.get("apiCount").toString().equals("2")),"serialized reverse group");
            check(list(model.get("detailRecords")).stream().anyMatch(v->map(v.get("source")).containsKey("TEST_CASES")),"detail contains test plans");
            String html=new String(Files.readAllBytes(out.resolve("index.html")),StandardCharsets.UTF_8);check(html.contains(shared.get("targetId").toString())&&html.contains("TYPE_MISMATCH"),"HTML same impact and case identifiers");
            check(Files.exists(out.resolve("01-API-Analysis.xlsx"))&&Files.notExists(out.resolve("02-Analysis-Details.xlsx")),"single Excel API book created");
            Files.write(source.resolve("Dispatch.java"),("package example; import org.springframework.web.bind.annotation.*; import org.springframework.stereotype.Service; import java.security.MessageDigest; "
                +"import org.springframework.beans.factory.annotation.*; import org.springframework.context.annotation.*; "
                +"@RestController class Dispatch { @Autowired @Qualifier(\"dispatch-label\") Contract service; @Autowired @Qualifier(\"alternative-label\") Contract secondary; "
                +"@GetMapping(\"/dispatch\") String get(@RequestParam String phoneNo){return service.select(phoneNo);} "
                +"@GetMapping(\"/explicit-qualifier\") String explicit(@RequestParam String q){return secondary.select(q);} "
                +"@GetMapping(\"/shadow\") String shadow(@RequestParam String q){ Contract service=null; return service.select(q); } } "
                +"@RestController class ConstructorDispatch { final Contract service; ConstructorDispatch(@Qualifier(\"dispatch-label\") Contract service){this.service=service;} "
                +"@GetMapping(\"/constructor-dispatch\") String get(@RequestParam String phoneNo){return this.service.select(phoneNo);} } "
                +"interface Contract {String select(String value);} @Service @Qualifier(\"alternative-label\") @Primary @Profile(\"qa-only\") class First implements Contract {public String select(String value){try {MessageDigest.getInstance(\"MD5\");}catch(Exception e){} return value;}} "
                +"@Service(\"dispatch-label\") class Second implements Contract {public String select(String value){return value;} public String select(int value){return null;}} abstract class Abstract implements Contract {} class Unrelated {public String select(String value){return value;}}").getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result candidates=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(source),null);Row dispatch=api(candidates.rows,"/dispatch");
            check(dispatch.dispatchFacts.size()==2,"two concrete direct implementation candidates");
            check(dispatch.dispatchFacts.stream().anyMatch(d->d.implementation.contains("First.select")&&d.beanDeclaration.contains("stereotype")),"stereotype evidence not Bean selection");
            check(dispatch.dispatchFacts.stream().anyMatch(d->d.implementation.contains("Second.select")),"second candidate retained");
            check(dispatch.dispatchFacts.stream().anyMatch(d->d.implementation.contains("First.select")&&d.beanDeclaration.contains("@Primary 선언")&&d.beanDeclaration.contains("프로필·조건 선언")&&d.beanDeclaration.contains("일치 미확인")),"primary, profile and nonmatching qualifier are separate candidate evidence");
            check(dispatch.dispatchFacts.stream().anyMatch(d->d.implementation.contains("Second.select")&&d.beanDeclaration.contains("@Qualifier 일치 후보")&&d.evidence.contains("주입 한정자 Dispatch.java:")),"matching explicit Spring bean name retains injection evidence");
            check(!dispatch.get("CALL_PATH").contains("dispatch-label")&&!dispatch.get("CALL_PATH").contains("qa-only"),"raw qualifier and profile values are not published");
            check(api(candidates.rows,"/explicit-qualifier").dispatchFacts.stream().anyMatch(d->d.implementation.contains("First.select")&&d.beanDeclaration.contains("구현 @Qualifier 선언")&&d.beanDeclaration.contains("일치 후보")),"explicit implementation qualifier contributes a candidate without promoting profile activity");
            Row shadow=api(candidates.rows,"/shadow"),constructor=api(candidates.rows,"/constructor-dispatch");
            check(shadow.dispatchFacts.size()==2&&shadow.dispatchFacts.stream().noneMatch(d->d.beanDeclaration.contains("주입 @Qualifier")),"same type local variable blocks field injection evidence");
            check(constructor.dispatchFacts.stream().anyMatch(d->d.implementation.contains("Second.select")&&d.beanDeclaration.contains("@Qualifier 일치 후보")),"single constructor's direct final-field dependency carries qualifier evidence");
            check(!dispatch.get("ISSUES").contains("WEAK_DIGEST"),"candidate does not propagate finding as executed");
            check(ImpactIndex.build(candidates.rows).reverse.stream().filter(v->v.get("kind").equals("DISPATCH_CANDIDATE")).count()==2,"candidate reverse relation");
            Path out2=root.resolve("out2");check(JaaCli.run(new String[]{"-s",source.toString(),"-o",out2.toString(),"-f","json"},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()))==3,"candidate actual report");
            Map<String,Object> model2=map(JsonReader.parse(new String(Files.readAllBytes(out2.resolve("analysis-result.json")),StandardCharsets.UTF_8)));
            check(list(model2.get("records")).stream().filter(v->"/dispatch".equals(map(v.get("fields")).get("PATH"))).anyMatch(v->list(map(v.get("facts")).get("dispatchCandidates")).size()==2),"typed candidate output");
            Files.write(source.resolve("Hierarchy.java"),("package example; interface SubContract extends Contract {} "
                +"class Third implements SubContract {public String select(String value){return value;}} "
                +"abstract class Base implements Contract {public String select(String value){return value;}} "
                +"class Fourth extends Base {} class Fifth extends Base {public String select(String value){return null;}} "
                +"interface Cyclic extends Cyclic, Contract {} class CycleImpl implements Cyclic {public String select(String value){return value;}} ").getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result hierarchy=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(source),null);Row expanded=api(hierarchy.rows,"/dispatch");
            check(expanded.dispatchFacts.size()==5,"direct and transitive implementations without cycle");
            check(expanded.dispatchFacts.stream().anyMatch(d->d.implementation.contains("Third.select")),"subinterface implementation");
            check(expanded.dispatchFacts.stream().anyMatch(d->d.implementation.contains("Base.select")&&d.evidence.contains("Fourth")),"inherited implementation");
            check(expanded.dispatchFacts.stream().anyMatch(d->d.implementation.contains("Fifth.select")),"overridden implementation");
            check(expanded.dispatchFacts.stream().noneMatch(d->d.implementation.contains("CycleImpl")),"cyclic hierarchy excluded");
            check(!expanded.get("ISSUES").contains("WEAK_DIGEST"),"transitive candidate is not execution proof");

            Files.write(source.resolve("Accounts.java"),("package example; import org.springframework.web.bind.annotation.*; "
                +"@RestController class Accounts { AccountsMapper mapper; @GetMapping(\"/accounts\") String get(){return mapper.lookup();} } "
                +"interface AccountsMapper { String lookup(); }").getBytes(StandardCharsets.UTF_8));
            Path resources=Files.createDirectories(source.resolve("src/main/resources/sql"));
            Files.write(resources.resolve("accounts.xml"),("<mapper namespace=\"example.AccountsMapper\">"
                +"<select id=\"lookup\">SELECT NAME FROM TEST_SCHEMA.MEMBER</select></mapper>").getBytes(StandardCharsets.UTF_8));
            Files.write(resources.resolveSibling("mybatis-config.xml"),("<!DOCTYPE configuration PUBLIC \"-//mybatis.org//DTD Config 3.0//EN\" \"https://mybatis.org/dtd/mybatis-3-config.dtd\">"
                +"<configuration><environments default=\"west\">"
                +"<environment id=\"west\"><transactionManager type=\"JDBC\"/><dataSource type=\"POOLED\"><property name=\"url\" value=\"jdbc:test:private-marker\"/></dataSource></environment>"
                +"<environment id=\"east\"><transactionManager type=\"JDBC\"/><dataSource type=\"JNDI\"/></environment>"
                +"</environments><mappers><mapper resource=\"sql/accounts.xml\"/></mappers></configuration>").getBytes(StandardCharsets.UTF_8));
            Path out3=root.resolve("out3");
            check(JaaCli.run(new String[]{"-s",source.toString(),"-o",out3.toString(),"-f","json"},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()))==3,"declared environments are candidate scope only");
            String scopeJson=new String(Files.readAllBytes(out3.resolve("analysis-result.json")),StandardCharsets.UTF_8);
            Map<String,Object> scopeModel=map(JsonReader.parse(scopeJson));
            Map<String,Object> accounts=list(scopeModel.get("records")).stream().filter(v->"/accounts".equals(map(v.get("fields")).get("PATH"))).findFirst().orElseThrow(AssertionError::new);
            List<Map<String,Object>> shapes=list(map(accounts.get("facts")).get("sqlShapes"));
            check(shapes.size()==1,"mapper resource shape attached to its qualified call");
            List<Map<String,Object>> scopes=list(shapes.get(0).get("dataSources"));
            check(scopes.size()==2&&scopes.stream().map(v->v.get("id")).distinct().count()==2,"same table distinguished across declared data sources");
            check(scopes.stream().anyMatch(v->v.get("name").equals("west")&&Boolean.TRUE.equals(v.get("configuredDefault")))
                &&scopes.stream().allMatch(v->"INFERRED".equals(v.get("confidence"))),"configured default remains a static candidate");
            check(list(scopeModel.get("reverseImpact")).stream().filter(v->"SQL_TABLE_SCOPE".equals(v.get("kind"))&&v.get("label").toString().contains("TEST_SCHEMA.MEMBER")).count()==2,"table reverse entries keep datasource identity");
            check(!scopeJson.contains("jdbc:test:private-marker"),"JDBC connection values never appear in evidence");

            Files.write(source.resolve("NestedBean.java"),("package example; import org.springframework.web.bind.annotation.*; import org.springframework.stereotype.*; import org.springframework.beans.factory.annotation.*; "
                +"interface NestedContract {String read();} class Container { @Component static class Worker implements NestedContract {public String read(){return \"ok\";}} } "
                +"@RestController class NestedBeans { @Qualifier(\"container.Worker\") NestedContract worker; @Qualifier(\"worker\") NestedContract ambiguous; "
                +"@GetMapping(\"/nested-bean\") String ok(){return worker.read();} @GetMapping(\"/wrong-bean\") String wrong(){return ambiguous.read();}}").getBytes(StandardCharsets.UTF_8));
            JavaSourceAnalyzer.Result nestedBeans=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(source),null);
            check(api(nestedBeans.rows,"/nested-bean").dispatchFacts.stream().anyMatch(d->d.beanDeclaration.contains("@Qualifier 일치 후보")),"default static nested component name retains its enclosing type");
            check(api(nestedBeans.rows,"/wrong-bean").dispatchFacts.stream().anyMatch(d->d.beanDeclaration.contains("@Qualifier 일치 미확인")),"simple nested class name is insufficient bean evidence");
            System.out.println("Impact and test plan checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path path:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);}}
    }
}
