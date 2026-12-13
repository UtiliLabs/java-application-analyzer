package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** DTO 상속·구체 제네릭·직렬화 제약의 정답과 오탐 방지 시험이다. 대상 소스는 컴파일하지 않는다. */
public final class DtoInheritanceTest {
    private static int checks;
    private static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
    private static void write(Path root,String file,String source)throws Exception{Files.write(root.resolve(file),source.getBytes(StandardCharsets.UTF_8));}
    private static boolean field(Row row,String direction,String path,String type){return row.fieldFacts.stream().anyMatch(f->f.direction.equals(direction)&&f.path.equals(path)&&f.type.equals(type));}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object value){return (Map<String,Object>)value;}
    public static void main(String[] args)throws Exception{
        Path root=Files.createTempDirectory("jaa-dto-inheritance-").toRealPath();
        try{
            write(root,"Base.java","package base; import com.fasterxml.jackson.annotation.*; import javax.validation.constraints.*; public class CreditBase<T> { @Min(300) @Max(900) public T creditScore; @JsonIgnore public String password; @JsonIgnore(false) public String phoneNo; @JsonProperty(access=JsonProperty.Access.WRITE_ONLY) public String writeNote; }");
            write(root,"Member.java","package customer; import base.CreditBase; import java.util.List; import javax.validation.constraints.*; import com.fasterxml.jackson.annotation.*; public class Member extends CreditBase<Integer> { public String memberId; public List<Contact> contacts; } class Contact {public String email;} class Envelope<T>{ public T data; } class Pair<T,U>{ public T first; public U second; } class Unknown extends Missing { public String phoneNo; } class Conflict extends CreditBase<Integer>{ public String creditScore; } class Node { public Node next; public String phoneNo; } class Raw<T>{ public T value;} @JsonIgnoreProperties({\"creditScore\"}) class Complex {public int creditScore;} class Accessor { @JsonProperty(\"credit_score\") public int getValue(){return 1;} public int value; } class Ambiguous { @JsonProperty(\"memberId\") public String id; public String memberId; }");
            write(root,"Api.java","package customer; import org.springframework.web.bind.annotation.*; import org.springframework.http.ResponseEntity; import java.util.List; @RestController class Api { @PostMapping(\"/member\") Member member(@RequestBody Member body){return body;} @PostMapping(\"/envelope\") ResponseEntity<Envelope<List<Member>>> envelope(@RequestBody Envelope<List<Member>> body){return ResponseEntity.ok(body);} @PostMapping(\"/pair\") Pair<Member,Integer> pair(@RequestBody Pair<Member,Integer> body){return body;} @PostMapping(\"/external-parent\") Unknown unknown(@RequestBody Unknown body){return body;} @PostMapping(\"/conflict\") Conflict conflict(@RequestBody Conflict body){return body;} @PostMapping(\"/cycle\") Node cycle(@RequestBody Node body){return body;} @PostMapping(\"/raw\") Raw raw(@RequestBody Raw body){return body;} @PostMapping(\"/wildcard\") Raw<?> wildcard(@RequestBody Raw<?> body){return body;} @PostMapping(\"/complex\") Complex complex(@RequestBody Complex body){return body;} @PostMapping(\"/accessor\") Accessor accessor(@RequestBody Accessor body){return body;} @PostMapping(\"/ambiguous\") Ambiguous ambiguous(@RequestBody Ambiguous body){return body;} }");
            JavaSourceAnalyzer.Result result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),"http://localhost:8080");
            Map<String,Row> rows=new HashMap<>();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(result.failed==0&&rows.size()==11,"all declarations parsed");
            Row member=rows.get("/member");Map<String,Object> request=map(member.requestStructure),response=map(member.responseStructure);
            check(field(member,"REQ","creditScore","java.lang.Integer"),"resolved inherited type");
            check(field(member,"RES","creditScore","java.lang.Integer"),"resolved inherited response type");
            check(member.get("REQ_CREDIT").equals("Y")&&member.get("RES_CREDIT").equals("Y"),"credit both directions");
            check(member.fieldFacts.stream().anyMatch(f->f.path.equals("creditScore")&&f.evidence.startsWith("Base.java:")),"base evidence retained");
            check(request.get("creditScore").equals(300)&&response.get("creditScore").equals(300),"resolved generic numeric constraints");
            check(request.containsKey("phoneNo")&&response.containsKey("phoneNo"),"JsonIgnore false preserves field");
            check(!request.containsKey("password")&&!response.containsKey("password"),"ignore true omits field");
            check(request.containsKey("writeNote")&&!response.containsKey("writeNote"),"direction across inheritance");
            check(member.fieldFacts.stream().anyMatch(f->f.direction.equals("REQ")&&f.path.equals("writeNote"))&&member.fieldFacts.stream().noneMatch(f->f.direction.equals("RES")&&f.path.equals("writeNote")),"write-only declaration direction");
            check(field(member,"REQ","contacts[].email","java.lang.String"),"nested collection declaration");
            check(member.get("CALL_READY").contains("합성 샘플")&&!member.get("POSTMAN_ID").isEmpty(),"resolved request generated");
            Row envelope=rows.get("/envelope");check(field(envelope,"REQ","data[].creditScore","java.lang.Integer"),"nested generic request");
            check(field(envelope,"RES","data[].creditScore","java.lang.Integer"),"response entity generic wrapper");
            check(envelope.requestStructure!=null&&envelope.responseStructure!=null,"generic wrapper shapes");
            Row pair=rows.get("/pair");check(field(pair,"REQ","first.creditScore","java.lang.Integer")&&field(pair,"REQ","second","java.lang.Integer"),"two generic arguments");
            check(pair.requestStructure!=null,"multiple generic shape");
            for(String path:Arrays.asList("/external-parent","/conflict","/cycle","/raw","/wildcard","/complex","/ambiguous")){
                Row row=rows.get(path);check(row.requestStructure==null&&row.get("POSTMAN_ID").isEmpty(),"unsafe shape blocked "+path);
            }
            check(rows.get("/external-parent").get("REQ_PI").equals("Y"),"known child field retained despite unresolved parent");
            check(rows.get("/conflict").get("DIAGNOSTICS").contains("이름 충돌"),"ambiguous inherited property diagnosed");
            check(rows.get("/cycle").get("DIAGNOSTICS").contains("순환 참조"),"cycle diagnosed");
            check(map(rows.get("/accessor").responseStructure).containsKey("credit_score")
                    &&!map(rows.get("/accessor").responseStructure).containsKey("value"),"explicit backed getter defines the wire property");
            check(!rows.get("/ambiguous").get("REQ_PI").equals("Y"),"conflict not classified as confirmed");
            write(root,"Nested.java","package customer; import org.springframework.web.bind.annotation.*; class Outer {static class Data {public String phoneNo;} @RestController static class Controller {@PostMapping(\"/inner1\") Outer.Data same(@RequestBody Outer.Data body){return body;}}} class Other {static class Data {public int creditScore;} @RestController static class Controller {@PostMapping(\"/inner2\") Other.Data same(@RequestBody Other.Data body){return body;}}} @RestController class NestedApi {@PostMapping(\"/inner-dto\") Outer.Data read(@RequestBody Outer.Data body){return body;}} ");
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            check(rows.get("/inner1").get("REQ_PI").equals("Y")&&rows.get("/inner2").get("REQ_CREDIT").equals("Y"),"qualified nested member types");
            check(!rows.get("/inner1").get("API_ID").equals(rows.get("/inner2").get("API_ID")),"nested controller stable identity collision prevention");
            check(field(rows.get("/inner-dto"),"REQ","phoneNo","java.lang.String")&&!field(rows.get("/inner-dto"),"REQ","creditScore","int"),"same-name nested DTO isolation");
            write(root,"Computed.java","package customer; import org.springframework.web.bind.annotation.*; @RestController class ComputedApi {@PostMapping(\"/computed\") Computed data(@RequestBody Computed body){return body;}} class Computed {public String memberId; public String getEmail(){return null;} public void setPhoneNo(String value){} }");
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);Row computed=result.rows.stream().filter(r->r.get("PATH").equals("/computed")).findFirst().get();
            check(computed.requestStructure==null&&computed.responseStructure==null&&computed.get("POSTMAN_ID").isEmpty(),"unbacked properties block incomplete samples");
            check(computed.get("REQ_PI").equals("Y")&&computed.get("RES_PI").equals("Y")&&computed.get("DIAGNOSTICS").contains("독립 접근자"),"known field retained with unresolved accessor");
            check(field(computed,"REQ","phoneNo","java.lang.String")&&field(computed,"RES","email","java.lang.String")
                    &&!field(computed,"REQ","email","java.lang.String")&&!field(computed,"RES","phoneNo","java.lang.String"),
                    "independent accessor preserves known wire keys without promoting the sample");
            write(root,"Ignored.java","package customer; import org.springframework.web.bind.annotation.*; import com.fasterxml.jackson.annotation.*; @RestController class IgnoreApi { @PostMapping(\"/ignored\") IgnoreChild get(@RequestBody IgnoreChild body){return body;} @PostMapping(\"/getters\") GetterOnly g(@RequestBody GetterOnly body){return body;} @PostMapping(\"/setters\") SetterOnly s(@RequestBody SetterOnly body){return body;} } class IgnoreBase {public String phoneNo;} @JsonIgnoreProperties({\"phoneNo\",\"credit_score\"}) class IgnoreChild extends IgnoreBase { @JsonProperty(\"credit_score\") public int score; public int pageSize;} @JsonIgnoreProperties(value={\"phoneNo\"},allowGetters=true) class GetterOnly {public String phoneNo; public int pageSize;} @JsonIgnoreProperties(value={\"phoneNo\"},allowSetters=true) class SetterOnly {public String phoneNo; public int pageSize;}");
            result=new JavaSourceAnalyzer().analyze(new SourceScanner().scan(root),null);rows.clear();for(Row row:result.rows)if(row.get("ROW_TYPE").equals("API"))rows.put(row.get("PATH"),row);
            Row ignored=rows.get("/ignored"),getter=rows.get("/getters"),setter=rows.get("/setters");
            check(ignored.requestStructure!=null&&ignored.responseStructure!=null,"supported ignore list still generates shape");
            check(!field(ignored,"REQ","phoneNo","java.lang.String")&&!field(ignored,"RES","credit_score","int"),"inherited and wire-name ignored");
            check(field(ignored,"REQ","pageSize","int")&&field(ignored,"RES","pageSize","int"),"other fields retained");
            check(!field(getter,"REQ","phoneNo","java.lang.String")&&field(getter,"RES","phoneNo","java.lang.String"),"allowGetters direction");
            check(field(setter,"REQ","phoneNo","java.lang.String")&&!field(setter,"RES","phoneNo","java.lang.String"),"allowSetters direction");
            System.out.println("DTO inheritance and generic checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(root)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
